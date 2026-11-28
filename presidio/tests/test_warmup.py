#!/usr/bin/env python3
"""Юнит-тесты прогрева и проверки готовности анализатора — без стенда.

Модуль `presidio_warmup.py` не тянет ни litellm, ни aiohttp, поэтому проверяется
напрямую на голом python3 (как test_metrics и test_noise_guard). Всё LOCALHOST:
TCP-сервер поднимается в самом тесте на эфемерном порту, сеть не нужна.

  python3 presidio/tests/test_warmup.py

Что фиксируем: разбор адреса анализатора; tcp_ready отличает открытый порт от
закрытого, не вися дольше таймаута; wait_ready_async дожидается ПОЗДНО
открывшегося порта (главный сценарий после рестарта) и возвращает False по
бюджету; AnalyzerWarmup доходит до HTTP-пробы и посылает on_result c ok=True,
а на недоступном адресе исчерпывает бюджет с ok=False.
"""

from __future__ import annotations

import asyncio
import json
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# Сначала наш репозиторий (python3 без стенда), затем контейнер (/app/guardrails)
# — тот же резолвер, что в test_metrics.
_FOR_CANDIDATES = [
    Path(__file__).resolve().parent.parent.parent / "litellm" / "guardrails",
    Path("/app/guardrails"),
]
for _guardrails in _FOR_CANDIDATES:
    if (_guardrails / "presidio_warmup.py").exists():
        sys.path.insert(0, str(_guardrails))
        break

import presidio_metrics  # noqa: F401,E402  (импорт до warmup: счётчики общие)
import presidio_warmup as w  # noqa: E402  (импорт после правки sys.path)

counter = {"passed": 0, "total": 0}


def check(name, actual, expected):
    ok = actual == expected
    counter["passed"] += 1 if ok else 0
    counter["total"] += 1
    print(f"[{'OK  ' if ok else 'FAIL'}] {name}")
    if not ok:
        print(f"      ожидалось: {expected!r}")
        print(f"      получено:  {actual!r}")


def free_port() -> int:
    """Эфемерный порт: слушаем и сразу закрываем, чтобы занять его точнее."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# --- split_base --------------------------------------------------------------
check("адрес с портом разбирается целиком",
      w.split_base("http://presidio-analyzer:3000"), ("presidio-analyzer", 3000))
check("без порта берутся дефолты схемы",
      w.split_base("https://analyzer.example.internal"),
      ("analyzer.example.internal", 443))
check("мусор даёт пустой адрес (ждать нечего)",
      w.split_base(""), ("", 0))

# --- tcp_ready ---------------------------------------------------------------
port = free_port()
check("порт без слушателя — не готов", w.tcp_ready("127.0.0.1", port, timeout=0.5), False)
server = ThreadingHTTPServer(("127.0.0.1", port), BaseHTTPRequestHandler)
threading.Thread(target=server.serve_forever, daemon=True).start()
time.sleep(0.2)
check("открытый порт — готов", w.tcp_ready("127.0.0.1", port, timeout=2.0), True)
check("пустой адрес — сразу False",
      w.tcp_ready("", 0, timeout=0.1), False)

# --- wait_ready_async: порт открывается ПОЗЖЕ (сценарий рестарта) ------------
late_port = free_port()
release = threading.Event()

def open_late():
    """Открыть порт через 1.5 c: ровно «воркер ещё грузит модели»."""
    if not release.wait(5.0):
        return
    server2 = ThreadingHTTPServer(("127.0.0.1", late_port), BaseHTTPRequestHandler)
    threading.Thread(target=server2.serve_forever, daemon=True).start()
    globals()["_late_server"] = server2  # держим живым до конца теста

threading.Thread(target=open_late, daemon=True).start()
threading.Timer(1.5, release.set).start()
started = time.monotonic()
result = asyncio.run(w.wait_ready_async("127.0.0.1", late_port, seconds=10, interval=0.3))
elapsed = time.monotonic() - started
check("поздно открытый порт дожидается", result, True)
check("ожидание вернулось не мгновенно (ждали > 1 c)", elapsed > 1.0, True)

result = asyncio.run(
    w.wait_ready_async("127.0.0.1", free_port(), seconds=1.0, interval=0.2)
)
check("бюджет исчерпан на закрытом порту", result, False)

# --- AnalyzerWarmup: HTTP-проба доходит до on_result -------------------------
results: list[dict] = []


class AnalyzerStub(BaseHTTPRequestHandler):
    """Микро-двойник анализатора: POST /analyze отвечает JSON-списком."""

    def do_POST(self):  # noqa: N802 (требует BaseHTTPRequestHandler)
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        # В пробе не должно быть ПДн — она уходит в логи анализатора;
        # язык обязателен (иначе анализатор отвечает 500 на POST /analyze).
        check("проба без ПДн", "сущности не маскируются" in body.get("text", ""), True)
        check("проба несёт язык", body.get("language"), "ru")
        payload = json.dumps({"results": []}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):  # тишина: тест не должен захламлять вывод
        return


stub_port = free_port()
stub = ThreadingHTTPServer(("127.0.0.1", stub_port), AnalyzerStub)
threading.Thread(target=stub.serve_forever, daemon=True).start()
warm = w.AnalyzerWarmup(
    api_base=f"http://127.0.0.1:{stub_port}",
    interval=1.0, max_seconds=10,
    on_result=results.append,
)
warm.start()
warm.join(timeout=15)
check("первая попытка = мгновенный успех (порт уже открыт)",
      (len(results), results[0]["ok"] if results else None,
       results[0]["attempts"] if results else None),
      (1, True, 1))
check("elapsed уложился в бюджет пробы", results[0]["elapsed_s"] < 5, True)

# --- AnalyzerWarmup: недоступный адрес → бюджет, ok=False -------------------
results_bad: list[dict] = []
warm_bad = w.AnalyzerWarmup(
    api_base="http://127.0.0.1:1",  # порт 1 не слушается никем
    interval=1.0, max_seconds=2.0,
    on_result=results_bad.append,
)
started = time.monotonic()
warm_bad.start()
warm_bad.join(timeout=15)
duration = time.monotonic() - started
check("прогрев сообщает об исчерпании бюджета",
      (len(results_bad), results_bad[0]["ok"] if results_bad else None,
       results_bad[0]["error"] if results_bad else None),
      (1, False, "ConnectionRefusedError"))
check("бюджет уважается, поток не вечный", 1.5 < duration < 6, True)

stub.shutdown()
server.shutdown()
print(f"\n{counter['passed']}/{counter['total']} проверок пройдено")
sys.exit(0 if counter["passed"] == counter["total"] else 1)
