"""Метрики Prometheus guardrail-а: счётчики маскировки, fail-open и гистограмма.

Почему отдельный модуль: он не зависит ни от litellm, ни от presidio, поэтому
импортируется юнит-тестами на голом python3 и не тянет тяжёлые пакеты.
Зависимость prometheus_client опциональна: есть образы, где её нет; чтобы
счётчики не «молчали», пишем собственную заглушку с той же текстовой выдачей
Prometheus (см. render_metrics). На образе litellm v1.108.0 prometheus_client
есть, задействуется полноценный путь.

Модель учёта — почему так:
  * `pii_masked_total{entity}` — сколько вхождений токена `<ENTITY_N>` появилось
    в замаскированном тексте. Тип сущности берём из имени токена, число
    вхождений — из текста (одна фраза с тремя ФИО честно даёт +3, а не +1).
  * `pii_unresolved_tokens_total` — токеноподобные остатки после разворота
    (см. presidio_token_normalize). Сигнал, что модель повредила токены сильнее,
    чем сумела починить нормализация: клиент видит `<PERSON_1>` вместо данных.
  * `pii_placeholder_instruction_added_total` — сколько запросов получили
    system-напоминание про плейсхолдеры (S2): инкремент = реальное добавление
    сообщения, без токенов в запросе и при уже имеющейся инструкции
    счётчик не растёт.
  * `pii_fail_open_total` — главная метрика безопасности: каждый инкремент
    означает, что текст ушёл провайдеру БЕЗ маскировки. Лог уже пишется
    (строка FAIL-OPEN), метрика нужна, чтобы алерт строился без раскопок
    логов и без требований удержания логов.
  * `pii_requests_total{result}` — исходы обработки запроса guardrail-ом:
    masked (замаскирован), blocked (BLOCK-сущность — запрос отклонён),
    fail_open (ушёл без маскировки), а в dry_run-режиме — detect (посчитано,
    текст не изменён), detect_blocked (замаскировано бы, но запрос бы
    отклонился — в теневом режиме BLOCK не срабатывает), detect_fail_open
    (анализ не удался). Ветка ответа не считается: это обработка
    того же запроса, иначе счётчик задвоится.
  * `pii_detect_total{entity}` — сколько вхождений каждого типа сухой прогон
    (dry_run: true) БЫ замаскировал. Счётчик отдельный от pii_masked_total:
    иначе обкатка правил фальсифицировала бы статистику настоящей маскировки.
  * `pii_analyze_seconds` — длительность вызова маскировки (анализатор +
    анонимайзер + накладные расходы базы). Верхние корзины расширены под
    длинные документы: анализ 50 КБ может идти секунды.
"""

from __future__ import annotations

import logging
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

logger = logging.getLogger("presidio-metrics")

# База имени гистограммы; счётчики объявлены так, чтобы выборки совпадали
# с договорённостью по именам (pii_..._total).
_HISTOGRAM_BASE = "pii_analyze_seconds"

# Токен канонической формы <PERSON_1>, <INN_RU_12>: тип сущности — до «_номер».
_TOKEN_RE = re.compile(r"^<([A-Za-z0-9_]+)_(\d+)>$")

# Дефолтные корзины prometheus_client + верхние для длинных документов.
_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0)

try:  # полноценный путь, если пакет установлен (так и на образе litellm)
    import prometheus_client

    _BACKEND = "prom"
    _registry = prometheus_client.REGISTRY

    _masked = prometheus_client.Counter(
        "pii_masked",
        "Masked PII token occurrences applied to request text",
        ["entity"],
    )
    _detect = prometheus_client.Counter(
        "pii_detect",
        "PII token occurrences that shadow mode (dry_run) WOULD have masked",
        ["entity"],
    )
    _unresolved = prometheus_client.Counter(
        "pii_unresolved_tokens",
        "PII-like leftovers shown to the client after unmasking",
    )
    _fail_open = prometheus_client.Counter(
        "pii_fail_open",
        "Requests that passed to the provider WITHOUT masking",
    )
    _requests = prometheus_client.Counter(
        "pii_requests",
        "Guardrail request outcomes",
        ["result"],
    )
    _warmup = prometheus_client.Counter(
        "pii_warmup",
        "Analyzer warm-up outcomes (ok / timeout)",
        ["result"],
    )
    _wait = prometheus_client.Counter(
        "pii_wait",
        "Requests that waited for the analyzer to become ready (ready / timeout)",
        ["result"],
    )
    _retries = prometheus_client.Counter(
        "pii_analyze_retries",
        "Retry attempts scheduled after a failed analysis call",
    )
    _placeholder = prometheus_client.Counter(
        "pii_placeholder_instruction_added",
        "System-placeholder-instruction messages appended to a masked request",
    )
    _analyze = prometheus_client.Histogram(
        "pii_analyze_seconds",
        "Duration of the masking call (analyzer + anonymizer)",
        buckets=list(_BUCKETS),
    )
except ImportError:  # заглушка без сторонних пакетов (тесты, минимальные образы)
    prometheus_client = None
    _BACKEND = "stub"

    class _StubMetric:
        """Мини-эквивалент Counter: хранит значения в простом dict.

        Потокобезопасность сознательно минимальная (один lock на метрику):
        заглушка нужна для тестов и минимальных образов, а не под нагрузкой.
        """

        def __init__(self, labelnames: tuple[str, ...] = ()):
            self.labelnames = labelnames
            self._lock = threading.Lock()
            self._values: dict[tuple[tuple[str, str], ...], float] = {}

        def labels(self, **kwargs):
            values = tuple((name, str(kwargs.get(name, ""))) for name in self.labelnames)
            return _StubElement(self, values)

        def inc(self, amount: float = 1.0) -> None:
            # Безлейбловый аналог .labels().inc(): как у prometheus_client.
            if self.labelnames:
                raise ValueError("у метрики с лейблами inc() без labels() недопустим")
            with self._lock:
                self._values[()] = self._values.get((), 0.0) + amount

        def _snapshot(self, values):
            return self._values.get(values)

    class _StubElement:
        def __init__(self, metric: "_StubMetric", values: tuple):
            self._metric = metric
            self._values = values

        def inc(self, amount: float = 1.0) -> None:
            with self._metric._lock:
                store = self._metric._values
                store[self._values] = store.get(self._values, 0.0) + amount

    class _StubHistogram:
        """Гистограмма: count/sum и кумулятивные корзины.

        Корзины считаем прямо в observe (значение целиком не храним): так
        заглушка выдаёт честные _bucket с лейблом le, которых ждёт Prometheus.
        """

        def __init__(self, buckets: tuple):
            self.buckets = buckets
            self._lock = threading.Lock()
            self._count = 0
            self._sum = 0.0
            self._bucket_counts = [0] * len(buckets)

        def observe(self, amount: float) -> None:
            with self._lock:
                self._count += 1
                self._sum += amount
                for i, bound in enumerate(self.buckets):
                    if amount <= bound:
                        self._bucket_counts[i] += 1

    _masked = _StubMetric(("entity",))
    _detect = _StubMetric(("entity",))
    _unresolved = _StubMetric()
    _fail_open = _StubMetric()
    _requests = _StubMetric(("result",))
    _warmup = _StubMetric(("result",))
    _wait = _StubMetric(("result",))
    _retries = _StubMetric()
    _placeholder = _StubMetric()
    _analyze = _StubHistogram(_BUCKETS)


def _entity_of(token: str) -> str | None:
    """Тип сущности из имени токена; None — токен не канонической формы.

    Почему мусор отбрасываем, а не кладём в лейбл «unknown»: словарь pii_tokens
    пишет апстрим, и его содержимое не наш контракт; лейблы с произвольными
    строками раздувают ряды метрики.
    """
    match = _TOKEN_RE.match(token or "")
    return match.group(1) if match else None


def record_masked(masked_text: str | None, tokens: dict) -> None:
    """Учесть замаскированные токены; masked_text — текст ПОСЛЕ маскировки.

    Вхождений считаем по тексту, когда он передан; без текста (legacy-путь
    pre-call, где замаскированные сообщения сидят внутри data) — по одному
    на токен. Занижение лучше нуля.
    """
    for token in tokens:
        entity = _entity_of(token)
        if entity is None:
            continue
        if isinstance(masked_text, str) and masked_text:
            occurrences = masked_text.count(token)
        else:
            occurrences = 1
        if occurrences > 0:
            _masked.labels(entity=entity).inc(occurrences)


def record_detect(masked_text: str | None, tokens: dict) -> None:
    """Учесть «виртуально замаскированные» токены теневого режима.

    Логика подсчёта та же, что в record_masked, но растёт отдельный счётчик:
    обкатка правил не должна смешиваться со статистикой настоящей маскировки.
    """
    for token in tokens:
        entity = _entity_of(token)
        if entity is None:
            continue
        if isinstance(masked_text, str) and masked_text:
            occurrences = masked_text.count(token)
        else:
            occurrences = 1
        if occurrences > 0:
            _detect.labels(entity=entity).inc(occurrences)


def summarize_entities(tokens: dict) -> dict[str, int]:
    """Сводка «тип сущности → сколько токенов» для строки в логе dry_run.

    Нужна журналу, а не метрикам: логировать токены нельзя (в них оригиналы),
    а сводка по типам показывает обкатку правил без ПДн.
    """
    summary: dict[str, int] = {}
    for token in tokens:
        entity = _entity_of(token)
        if entity is None:
            continue
        summary[entity] = summary.get(entity, 0) + 1
    return summary


def record_unresolved(count: int) -> None:
    """Токеноподобные остатки после разворота; ноль не пишем — метрика про инциденты."""
    if count > 0:
        # У безлейбловых счётчиков prometheus_client запрещён .labels():
        # инкремент идём напрямую, заглушка поддерживает тот же вызов.
        _unresolved.inc(count)


def record_fail_open() -> None:
    """Запрос ушёл без маскировки. Вызывается ровно рядом с логом FAIL-OPEN."""
    _fail_open.inc(1)


def record_request(result: str) -> None:
    """Исход обработки запроса: masked / blocked / fail_open."""
    _requests.labels(result=result).inc(1)


def record_warmup(result: str) -> None:
    """Исход фонового прогрева анализатора: ok (двигатель отвечает) / timeout.

    Прогрев — служебный вызов, в pii_requests_total его сознательно нет:
    там лежат исходы клиентских запросов, и служебная проба исказила бы
    соотношение masked/fail_open.
    """
    _warmup.labels(result=result).inc(1)


def record_wait(result: str) -> None:
    """Исход ожидания готовности анализатора: ready / timeout.

    Счётчик нужен, чтобы отличать «запросы честно дождались анализатор» от
    «бюджет ожидания кончился и запросы пошли по fail-open»: рост
    pii_wait_total{result="timeout"} — сигнал поднять wait_for_analyzer_timeout
    или разбираться с анализатором.
    """
    _wait.labels(result=result).inc(1)


def record_retry() -> None:
    """Планирован один повтор анализа после неудачи (без счетчиков исходов:

    исход повтора и так виден по pii_requests_total; счётчик полезен, чтобы
    видеть, как часто ретрай вообще стреляет — на живом стенде это и есть
    доля запросов, спасённых от fail-open повтором).
    """
    _retries.inc(1)


def record_placeholder_instruction() -> None:
    """В запрос добавлена system-инструкция про плейсхолдеры (S2).

    Вызывается ровно один раз на запрос с токенами и только при реальном
    добавлении сообщения (идемпотентность по метке отфильтровывает повторы):
    счётчик = числу запросов, к которым модель получила предупреждение.
    """
    _placeholder.inc(1)


def observe_analyze(seconds: float) -> None:
    """Длительность маскировки; отрицательное игнорируем (по смыслу не бывает)."""
    if seconds >= 0:
        _analyze.observe(seconds)


def get_sample(sample_name: str, labels: dict | None = None):
    """Значение выборки (pii_..._total/_count/_sum/_bucket) — для юнит-тестов и пробников.

    Единая точка чтения: одинаковые проверки работают и на полноценном
    prometheus_client, и на заглушке.
    """
    labels = labels or {}
    if _BACKEND == "stub":
        return _stub_sample(sample_name, labels)
    return prometheus_client.REGISTRY.get_sample_value(sample_name, labels)


def _stub_sample(sample_name: str, labels: dict):
    """Чтение значений заглушки по тем же именам, что выдаёт экспозиция."""
    if sample_name == "pii_masked_total":
        return _masked._snapshot((("entity", labels.get("entity", "")),))
    if sample_name == "pii_detect_total":
        return _detect._snapshot((("entity", labels.get("entity", "")),))
    if sample_name == "pii_unresolved_tokens_total":
        return _unresolved._snapshot(())
    if sample_name == "pii_fail_open_total":
        return _fail_open._snapshot(())
    if sample_name == "pii_requests_total":
        return _requests._snapshot((("result", labels.get("result", "")),))
    if sample_name == "pii_warmup_total":
        return _warmup._snapshot((("result", labels.get("result", "")),))
    if sample_name == "pii_wait_total":
        return _wait._snapshot((("result", labels.get("result", "")),))
    if sample_name == "pii_analyze_retries_total":
        return _retries._snapshot(())
    if sample_name == "pii_placeholder_instruction_added_total":
        return _placeholder._snapshot(())
    if sample_name == _HISTOGRAM_BASE + "_count":
        return float(_analyze._count)
    if sample_name == _HISTOGRAM_BASE + "_sum":
        return _analyze._sum
    if sample_name == _HISTOGRAM_BASE + "_bucket":
        if labels.get("le") == "+Inf":
            return float(_analyze._count)
        bound = float(labels.get("le", "nan"))
        for i, b in enumerate(_analyze.buckets):
            if b == bound:
                return float(_analyze._bucket_counts[i])
    return None


def render_metrics() -> str:
    """Текстовая экспозиция Prometheus (для /metrics у заглушки и для тестов)."""
    if _BACKEND != "stub":
        from prometheus_client import generate_latest

        return generate_latest(prometheus_client.REGISTRY).decode()

    # Заглушка: рисуем сами. Имена и отсутствие ведущего «#» по формату
    # Prometheus — чтобы curl/grep для проверок workbook-скриптов не отличался.
    lines: list[str] = []
    add = lines.append
    add("# HELP pii_masked_total Замаскированные вхождения PII-токенов по типу сущности")
    add("# TYPE pii_masked_total counter")
    # Ключи значений — кортеж пар (лейбл, значение); берём значение первого
    # лейбла (entities/result единственные в своих счётчиках).
    for key, value in sorted(_masked._values.items()):
        add(f'pii_masked_total{{entity="{key[0][1]}"}} {value}')
    add("# HELP pii_detect_total Вхождения ПДн, которые теневой режим БЫ замаскировал")
    add("# TYPE pii_detect_total counter")
    for key, value in sorted(_detect._values.items()):
        add(f'pii_detect_total{{entity="{key[0][1]}"}} {value}')
    add("# HELP pii_unresolved_tokens_total Токеноподобные остатки после разворота")
    add("# TYPE pii_unresolved_tokens_total counter")
    if _unresolved._values:
        add(f"pii_unresolved_tokens_total {_unresolved._values[()]}")
    add("# HELP pii_fail_open_total Запросы без маскировки (fail-open)")
    add("# TYPE pii_fail_open_total counter")
    if _fail_open._values:
        add(f"pii_fail_open_total {_fail_open._values[()]}")
    add("# HELP pii_requests_total Исходы обработки запросов guardrail-ом")
    add("# TYPE pii_requests_total counter")
    for key, value in sorted(_requests._values.items()):
        add(f'pii_requests_total{{result="{key[0][1]}"}} {value}')
    add("# HELP pii_warmup_total Исходы фонового прогрева анализатора")
    add("# TYPE pii_warmup_total counter")
    for key, value in sorted(_warmup._values.items()):
        add(f'pii_warmup_total{{result="{key[0][1]}"}} {value}')
    add("# HELP pii_wait_total Запросы, дожидавшиеся готовности анализатора")
    add("# TYPE pii_wait_total counter")
    for key, value in sorted(_wait._values.items()):
        add(f'pii_wait_total{{result="{key[0][1]}"}} {value}')
    add("# HELP pii_analyze_retries_total Повторы анализа после первой неудачи")
    add("# TYPE pii_analyze_retries_total counter")
    if _retries._values:
        add(f"pii_analyze_retries_total {_retries._values[()]}")
    add("# HELP pii_placeholder_instruction_added_total System-инструкции про плейсхолдеры в запросах")
    add("# TYPE pii_placeholder_instruction_added_total counter")
    if _placeholder._values:
        add(f"pii_placeholder_instruction_added_total {_placeholder._values[()]}")
    add("# HELP pii_analyze_seconds Длительность маскировки (секунды)")
    add("# TYPE pii_analyze_seconds histogram")
    for i, bound in enumerate(_analyze.buckets):
        add(f'pii_analyze_seconds_bucket{{le="{bound:g}"}} {_analyze._bucket_counts[i]}')
    add(f'pii_analyze_seconds_bucket{{le="+Inf"}} {_analyze._count}')
    add(f"pii_analyze_seconds_sum {_analyze._sum}")
    add(f"pii_analyze_seconds_count {_analyze._count}")
    return "\n".join(lines) + "\n"


class _MetricsHandler(BaseHTTPRequestHandler):
    """Минимальный /metrics только у заглушки: GET отдаёт экспозицию."""

    def do_GET(self) -> None:  # noqa: N802 (требует BaseHTTPRequestHandler)
        if self.path.rstrip("/") == "/metrics":
            body = render_metrics().encode()
            self.send_response(200)
        else:
            body = b"404 not found\n"
            self.send_response(404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        # Не логируем каждый скрейп: в проде это шум, а агентка скрейпит часто.
        return


def start_metrics_server():
    """Экспорт метрик по HTTP на порту из PII_METRICS_PORT (0/пусто = выключен).

    Порт берём из окружения, а не из аргумента: compose передаёт его контейнеру
    litellm, а модуль остаётся нейтральным для тестов без стенда. Демон-потоки:
    сервер не должен держать процесс при shutdown.
    """
    raw = (os.environ.get("PII_METRICS_PORT") or "").strip()
    if not raw or raw == "0":
        return None
    try:
        port = int(raw)
    except ValueError:
        logger.warning(
            "presidio-metrics: PII_METRICS_PORT=%r не число — экспорт выключен", raw
        )
        return None

    try:
        if _BACKEND == "stub":
            server = ThreadingHTTPServer(("0.0.0.0", port), _MetricsHandler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
        else:
            prometheus_client.start_http_server(port)
        logger.info("presidio-metrics: экспорт метрик на :%d", port)
        return port
    except OSError as e:
        # Порт занят другим воркером или повторным импортом — метрики продолжают
        # инкрементироваться, просто этот процесс не отдаёт /metrics сам.
        logger.warning(
            "presidio-metrics: экспорт на :%d не поднят (%s: %s)",
            port, type(e).__name__, e,
        )
        return None


# Экспорт поднимается при импорте модуля: guardrail загружается конфигом litellm
# один раз за процесс, никаких дополнительных точек вешать не нужно.
_web_port = None if __name__ == "__main__" else start_metrics_server()
