#!/usr/bin/env python3
"""Измерение «окна fail-open» после рестарта анализатора (задача C2).

Что измеряет:
  * analyzer_ready_s — через сколько после рестарта анализатор готов
    (порт 3000 открывается только после загрузки NLP-моделей, поэтому
    /health=200 означает «движок готов»);
  * fail_open_requests — сколько пробных запросов к модели с guardrail ушли
    провайдеру БЕЗ маскировки (дельта pii_fail_open_total за окно);
  * first_masked_t — на какой секунде первый запрос обработан С маскировкой
    (дельта pii_requests_total{result="masked"}).

Запускается НА СТЕНДЕ: нужен docker (пробный запрос выполняется внутри
контейнера шлюза, ведь его порт 4000 не публикуется на хост; готовность
анализатора опрашивается в его контейнере) и локальный порт метрик
guardrail-а (127.0.0.1:9090). Мастер-ключ берётся из окружения — секретов
в самом скрипте нет.

Использование (на стенде, из каталога стека):
    set -a; source .env; set +a   # LITELLM_MASTER_KEY в окружение
    python3 measure_failopen_window.py            # замер живого стенда
    python3 measure_failopen_window.py --restart  # рестарт анализатора + замер

Вывод: человекочитаемый трассировка + итоговый блок JSON.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request

# Имена контейнеров и адреса — значения «из коробки» для compose-проекта по
# умолчанию; всё переопределяется ключами запуска, поэтому скрипт без правок
# работает на любом стенде.
DEFAULT_GATEWAY_CONTAINER = "litellm-litellm-1"
DEFAULT_ANALYZER_CONTAINER = "litellm-presidio-analyzer-1"
DEFAULT_METRICS_URL = "http://127.0.0.1:9090/metrics"
# Пробный текст без ПДн: для замера важен факт вызова /analyze, а не спаны.
PROBE_TEXT = "Ответь одним словом: тест"
PROBE_MODEL_DEFAULT = "pro-turbo-obf"


def run(cmd: list[str], stdin: str | None = None) -> tuple[int, str]:
    """Запуск внешней команды: ошибка (кроме таймаута) не валяет замер."""
    try:
        proc = subprocess.run(cmd, input=stdin, capture_output=True,
                              text=True, timeout=3600)
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "timeout"


# --- счётчики guardrail-а -----------------------------------------------------

COUNTER_RE = re.compile(
    r"^(pii_[a-z_]+)(?:\{([^}]*)\})?\s+([0-9.eE+]+)$", re.MULTILINE
)


def read_metrics(url: str) -> dict[str, float]:
    """Плоская карта «имя{лейблы} -> значение» из экспозиции Prometheus."""
    with urllib.request.urlopen(url, timeout=10) as resp:
        body = resp.read().decode("utf-8", "replace")
    values: dict[str, float] = {}
    for match in COUNTER_RE.finditer(body):
        name, labels, raw = match.group(1), match.group(2) or "", match.group(3)
        # Ключ храним в виде «имя{лейблы}» — ровно как его передаёт counter();
        # у счётчиков без лейблов имя и есть ключ.
        values[f"{name}{{{labels}}}" if labels else name] = float(raw)
    return values


def counter(values: dict[str, float], name: str, labels: str = "") -> float:
    return float(values.get(f"{name}{labels}", 0.0))


# --- готовность анализатора и пробный запрос ----------------------------------

def poll_analyzer_ready(container: str, deadline: float,
                        interval: float = 1.0) -> tuple[bool, float]:
    """Ждём /health=200 внутри контейнера анализатора: (готов, elapsed)."""
    probe = ("import urllib.request;"
             "urllib.request.urlopen('http://localhost:3000/health',timeout=3)")
    start = time.monotonic()
    while time.monotonic() - start < deadline:
        code, _ = run(["docker", "exec", container, "python", "-c", probe])
        if code == 0:
            return True, time.monotonic() - start
        time.sleep(interval)
    return False, time.monotonic() - start


def send_probe(container: str, model: str, key_env: str,
               timeout: int) -> dict:
    """Один запрос к модели с guardrail через локальный API шлюза.

    Скрипт проб inject-ается в container через stdin (python -), результат —
    одна строка JSON в stdout. У проблемы запасной таймаут больше cap замера:
    в режиме wait_for_analyzer=true запрос честно ждёт готовности.
    """
    probe_script = f"""
import json, os, time, urllib.error, urllib.request
body = json.dumps({{"model": {model!r},
    "messages": [{{"role": "user", "content": {PROBE_TEXT!r}}}],
    "max_tokens": 5}}).encode()
req = urllib.request.Request(
    "http://127.0.0.1:4000/v1/chat/completions", data=body,
    headers={{"Authorization": "Bearer " + os.environ[{key_env!r}],
              "Content-Type": "application/json"}})
t = time.monotonic()
try:
    r = urllib.request.urlopen(req, timeout={timeout})
    print(json.dumps({{"http": r.status, "elapsed": round(time.monotonic()-t, 1)}}))
except urllib.error.HTTPError as e:
    print(json.dumps({{"http": e.code, "elapsed": round(time.monotonic()-t, 1),
        "body": e.read()[:160].decode(errors="replace")}}))
except Exception as e:
    print(json.dumps({{"http": 0, "elapsed": round(time.monotonic()-t, 1),
        "err": type(e).__name__, "msg": str(e)[:160]}}))
"""
    code, out = run(["docker", "exec", "-i", container, "python", "-"],
                    stdin=probe_script)
    if code == 0:
        lines = out.strip().splitlines()
        if lines:
            try:
                return json.loads(lines[-1])
            except json.JSONDecodeError:
                pass
    return {"http": 0, "elapsed": None, "note": out.strip()[:160]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway-container", default=DEFAULT_GATEWAY_CONTAINER)
    parser.add_argument("--analyzer-container", default=DEFAULT_ANALYZER_CONTAINER)
    parser.add_argument("--service", default="presidio-analyzer",
                        help="имя сервиса analyzer-а в docker-compose.yml")
    parser.add_argument("--metrics-url", default=DEFAULT_METRICS_URL)
    parser.add_argument("--model", default=PROBE_MODEL_DEFAULT,
                        help="модель с guardrail (имя из config.yaml)")
    parser.add_argument("--key-env", default="LITELLM_MASTER_KEY",
                        help="переменная окружения с мастер-ключом")
    parser.add_argument("--restart", action="store_true",
                        help="перезапустить анализатор перед замером")
    parser.add_argument("--recreate", action="store_true",
                        help="пересоздать контейнер (docker compose up --force-recreate) -"
                             "холодный сценарий из OPERATIONS")
    parser.add_argument("--cap", type=float, default=180.0,
                        help="сколько секунд ждать первого masked-запроса")
    parser.add_argument("--probe-timeout", type=int, default=300,
                        help="таймаут одного пробного запроса, секунд")
    parser.add_argument("--interval", type=float, default=2.0)
    args = parser.parse_args()

    key = os.environ.get(args.key_env)
    if not key:
        print(f"Нет {args.key_env} в окружении: set -a; source .env; set +a",
              file=sys.stderr)
        return 2

    before = read_metrics(args.metrics_url)
    if args.restart or args.recreate:
        # Рестарт/пересоздание только анализатора: шлюз продолжает принимать
        # запросы — это ровно сценарий «аварийный рестарт анализатора».
        if args.recreate:
            cmd = ["docker", "compose", "up", "-d", "--force-recreate", args.service]
        else:
            cmd = ["docker", "restart", args.analyzer_container]
        print(f"# {cmd}", flush=True)
        code, out = run(cmd)
        if code != 0:
            print(out, file=sys.stderr)
            return 1
    t0 = time.monotonic()

    # Готовность анализатора меряем параллельно с пробами (фоновая нить).
    ready_result: dict = {}

    def poll_ready() -> None:
        ok, elapsed = poll_analyzer_ready(args.analyzer_container, args.cap + 60)
        ready_result["ok"] = ok
        ready_result["elapsed"] = elapsed

    threading.Thread(target=poll_ready, daemon=True).start()

    prev_fo = counter(before, "pii_fail_open_total")
    prev_masked = counter(before, "pii_requests_total", '{result="masked"}')
    prev_retries = counter(before, "pii_analyze_retries_total")
    probes: list[dict] = []
    fo_at: list[float] = []
    first_masked: float | None = None

    print(f"# t0=анализатор стартует; cap={args.cap}s; model={args.model}",
          flush=True)
    while time.monotonic() - t0 < args.cap:
        t_probe = time.monotonic() - t0
        result = send_probe(args.gateway_container, args.model,
                            args.key_env, args.probe_timeout)
        result["t"] = round(t_probe, 1)
        probes.append(result)
        now = time.monotonic() - t0
        metrics = read_metrics(args.metrics_url)
        cur_fo = counter(metrics, "pii_fail_open_total")
        cur_masked = counter(metrics, "pii_requests_total", '{result="masked"}')
        if cur_fo > prev_fo:
            fo_at.append(now)
            prev_fo = cur_fo
        if cur_masked > prev_masked:
            prev_masked = cur_masked
            if first_masked is None:
                first_masked = now
        print(f"  t={now:6.1f}s  probe http={result.get('http')} "
              f"elapsed={result.get('elapsed')}  "
              f"fail_open={fo_at and round(fo_at[-1], 1)}  "
              f"first_masked={first_masked and round(first_masked, 1)}",
              flush=True)
        if first_masked is not None and now - first_masked >= args.interval:
            # Уже увидели первый замаскированный запрос — окно закрылось;
            # одна контрольная пойдёт после паузы, замер завершён.
            break
        time.sleep(args.interval)

    after = read_metrics(args.metrics_url)
    ready_ok = ready_result.get("ok", False)
    summary = {
        "model": args.model,
        "analyzer_ready_s": round(ready_result.get("elapsed", 0), 1)
        if ready_ok else None,
        "fail_open_requests": len(fo_at),
        "fail_open_last_t": round(fo_at[-1], 1) if fo_at else None,
        "first_masked_t": round(first_masked, 1)
        if first_masked is not None else None,
        "probes": len(probes),
        "probe_timeline": [
            {"t": p.get("t"), "http": p.get("http"), "elapsed": p.get("elapsed")}
            for p in probes
        ],
        "deltas": {
            "fail_open": round(counter(after, "pii_fail_open_total")
                               - counter(before, "pii_fail_open_total")),
            "masked": round(counter(after, "pii_requests_total",
                                    '{result="masked"}')
                            - counter(before, "pii_requests_total",
                                      '{result="masked"}')),
            "retries": round(counter(after, "pii_analyze_retries_total")
                             - prev_retries),
        },
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if first_masked is not None else 1


if __name__ == "__main__":
    sys.exit(main())
