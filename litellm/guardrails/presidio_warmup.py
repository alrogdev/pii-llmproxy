"""Прогрев и проверка готовности анализатора (сокращение окна fail-open).

Почему отдельный модуль: как presidio_metrics и presidio_token_normalize, он
не зависит ни от litellm, ни от aiohttp — импортируется юнит-тестами на голом
python3 и не тянет тяжёлые пакеты.

Что происходит после рестарта анализатора (проверено на живом стенде):
  * пока контейнера нет (пауза останова старого и запуска нового) — соединение
    отвергается мгновенно, guardrail получает ошибку и при fail-open отправляет
    текст провайдеру БЕЗ маскировки;
  * когда контейнер поднялся — сокет уже слушает (мастер-процесс gunicorn
    биндит порт ДО вилки воркера), но воркер ещё грузит NLP-модели, поэтому
    /analyze стоит в очереди и упирается в таймаут guardrail — тот же
    fail-open, только медленный (до 30 с на запрос).

Отсюда две утилиты:
  * wait_ready / wait_ready_async — опрос TCP-порта: порт открыт = шлюз
    анализатора жив и запросы дошли до очереди; они будут обслужены, как
    только воркер прогрузится, — значит, ждать имеет смысл;
  * AnalyzerWarmup — фоновый поток (стартует при загрузке guardrail-а, т.е. в
    entrypoint-процессе LiteLLM): POST /analyze светового текста, пока
    анализатор не ответит. Прогревает NLP-модели до первого боевого запроса
    и даёт метрику/лог «анализатор готов», не блокируя остальные модели —
    поток daemon, LiteLLM стартует и обслуживает трафик как обычно.
"""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
import urllib.parse
import urllib.request


def split_base(api_base: str) -> tuple[str, int]:
    """(host, port) из адреса анализатора; порт по умолчанию — 80.

    Функция нужна и синхронному прогреву, и асинхронному ожиданию: оба работают
    на уровне TCP, потому что «порт открыт» и «воркер отвечает» — почти одно и
    то же (порт открывает мастер-процесс, воркера обслуживают сразу после
    прогрузки моделей).
    """
    parsed = urllib.parse.urlsplit(api_base or "")
    host = parsed.hostname or ""
    if not host:
        return "", 0
    if parsed.port:
        return host, int(parsed.port)
    return host, 443 if parsed.scheme == "https" else 80


def tcp_ready(host: str, port: int, timeout: float = 2.0) -> bool:
    """Успешное TCP-соединение за timeout секунд — анализатор слушает порт."""
    if not host or not port:
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


async def wait_ready_async(host: str, port: int, seconds: float,
                           interval: float = 2.0) -> bool:
    """Асинхронный опрос порта до seconds секунд: True = готов, False = бюджет исчерпан.

    Интервал между попытками сознательно больше нуля: синхронный воркер
    анализатора всё равно обслужит queued-запрос только после прогрузки,
    долбить порт чаще — только шум в логах соединений.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max(0.0, seconds)
    while True:
        if await _connect_async(loop, host, port, min(2.0, max(0.1, interval))):
            return True
        if loop.time() >= deadline:
            return False
        await asyncio.sleep(interval)


async def _connect_async(loop: asyncio.AbstractEventLoop, host: str,
                         port: int, timeout: float) -> bool:
    if not host or not port:
        return False
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # noqa: BLE001 - закрытие сокета не важнее результата
            pass
        return True
    except (OSError, asyncio.TimeoutError):
        return False


class AnalyzerWarmup(threading.Thread):
    """Фоновый прогрев: POST /analyze, пока анализатор не ответит (или ddl).

    Поток живёт недолго: либо добился ответа, либо исчерпал бюджет
    (warm_up_max_seconds) и завершается. Ни один исход не блокирует LiteLLM:
    daemon=True, все ошибки проглатываются в результат.

    Результат уходит в один колбэк on_result(result: dict) с ключами:
      ok        — ответил ли /analyze до истечения бюджета;
      elapsed_s — время от старта потока до ответа (или до отказа);
      attempts  — сколько попыток сделано (для лога и метрики);
      error     — класс последней ошибки (строкой), если была.
    """

    # Текст пробы без ПДн: смысл пробы — «движок отвечает», а не спаны.
    PROBE_TEXT = "Прогрев анализатора: сущности не маскируются (служебный запрос)"

    def __init__(
        self,
        api_base: str,
        interval: float = 5.0,
        max_seconds: float = 900.0,
        analyze_timeout: float = 30.0,
        language: str = "ru",
        on_result=None,
    ) -> None:
        super().__init__(name="presidio-warmup", daemon=True)
        self.api_base = api_base
        self.host, self.port = split_base(api_base)
        # Язык обязателен для /analyze (иначе анализатор отвечает 500 «No
        # language provided») — берём из guardrail (presidio_language).
        self.language = language or "ru"
        # Пока TCP не открыт, POST бессмысленен: пробуем почти сразу после
        # старта контейнера и дальше реже — сначала быстрый опрос порта.
        self.tcp_interval = max(0.5, min(2.0, interval))
        self.interval = max(1.0, float(interval))
        self.max_seconds = max(1.0, float(max_seconds))
        self.analyze_timeout = max(1.0, float(analyze_timeout))
        self.on_result = on_result

    def run(self) -> None:  # noqa: D102 - имя говорит само
        started = time.monotonic()
        deadline = started + self.max_seconds
        attempts = 0
        last_error: str = ""
        while time.monotonic() < deadline:
            if not tcp_ready(self.host, self.port, timeout=self.tcp_interval):
                last_error = "ConnectionRefusedError"
                time.sleep(self.tcp_interval)
                continue
            attempts += 1
            ok, error = self._post_analyze()
            if ok:
                self._emit({
                    "ok": True,
                    "elapsed_s": round(time.monotonic() - started, 1),
                    "attempts": attempts,
                    "error": None,
                })
                return
            last_error = error
            time.sleep(self.interval)
        self._emit({
            "ok": False,
            "elapsed_s": round(time.monotonic() - started, 1),
            "attempts": attempts,
            "error": last_error or "TimeoutError",
        })

    def _post_analyze(self) -> tuple[bool, str]:
        """Один POST /analyze: (ответил ли, класс ошибки)."""
        payload = json.dumps({
            "text": self.PROBE_TEXT,
            # Язык обязателен: без него анализатор отвечает 500.
            "language": self.language,
        }).encode("utf-8")
        url = self.api_base.rstrip("/") + "/analyze"
        request = urllib.request.Request(
            url, data=payload, headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(request, timeout=self.analyze_timeout):
                return True, ""
        except Exception as e:  # noqa: BLE001 - любой сбой = «ещё не готов»
            return False, type(e).__name__

    def _emit(self, result: dict) -> None:
        if self.on_result is None:
            return
        try:
            self.on_result(result)
        except Exception:  # noqa: BLE001 - колбэк не должен ронять поток
            pass
