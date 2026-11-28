#!/usr/bin/env python3
"""Юнит-тесты метрик Prometheus guardrail-а — без стенда, модели и сети.

Модуль `presidio_metrics.py` не тянет ни litellm, ни presidio, поэтому
проверяется напрямую на голом python3 (как test_noise_guard и
test_token_normalize). prometheus_client опционален: тест проходит в обеих
конфигурациях; проверки выдачи заглушки применимы только к ней (в образе
litellm экспозицию отдаёт prometheus_client).

  python3 presidio/tests/test_metrics.py

Что фиксируем: счётчик маскировки считает вхождения по типу сущности и не
падает на неканонических токенах; fail-open и исходы запроса инкрементируются
раздельно по лейблам; unresolved с нулём и отрицательный не растят метрику;
гистограмма копит count/sum/кумулятивные корзины; текстовая экспозиция
заглушки содержит все договорённые имена выборок.
"""

import os
import sys
from pathlib import Path

# Экспорт по HTTP в тесте ни к чему: гасим порт ДО первого импорта модуля,
# иначе процесс теста попробует занять 9090 рядом с litellm (в docker exec).
os.environ["PII_METRICS_PORT"] = "0"

_FOR_CANDIDATES = [
    Path(__file__).resolve().parent.parent.parent / "litellm" / "guardrails",
    Path("/app/guardrails"),
]
for _guardrails in _FOR_CANDIDATES:
    if (_guardrails / "presidio_metrics.py").exists():
        sys.path.insert(0, str(_guardrails))
        break

import presidio_metrics as m  # noqa: E402  (импорт после правки sys.path)

counter = {"passed": 0, "total": 0}


def check(name, actual, expected):
    ok = actual == expected
    counter["passed"] += 1 if ok else 0
    counter["total"] += 1
    print(f"[{'OK  ' if ok else 'FAIL'}] {name}")
    if not ok:
        print(f"      ожидалось: {expected!r}")
        print(f"      получено:  {actual!r}")


def sample(name, labels=None):
    """Отсутствующая выборка читается как 0: удобно для дельт."""
    value = m.get_sample(name, labels)
    return 0.0 if value is None else float(value)


# --- pii_masked_total{entity} ------------------------------------------------
base = sample("pii_masked_total", {"entity": "PERSON"})
m.record_masked("Здравствуйте, <PERSON_1> и снова <PERSON_1>, а также <PERSON_17>",
                {"<PERSON_1>": "Иванов", "<PERSON_17>": "Петрова"})
check("маскировка: вхождения одного типа суммируются",
      sample("pii_masked_total", {"entity": "PERSON"}) - base, 3.0)

base = sample("pii_masked_total", {"entity": "INN_RU"})
m.record_masked("ИНН <INN_RU_1> подтверждён", {"<INN_RU_1>": "7707083893"})
check("тип сущности берётся из имени токена",
      sample("pii_masked_total", {"entity": "INN_RU"}) - base, 1.0)

base = sample("pii_masked_total", {"entity": "PHONE"})
m.record_masked(None, {"<PHONE_1>": "+7 (495) 500-55-50"})
check("без текста считаем по одному на токен (legacy-путь)",
      sample("pii_masked_total", {"entity": "PHONE"}) - base, 1.0)

base = sample("pii_masked_total", {"entity": "PERSON"})
m.record_masked("текст без токенов", {"<PERSON 1>": "Иванов"})
check("неканонический токен не растит метрику",
      sample("pii_masked_total", {"entity": "PERSON"}) - base, 0.0)

base = sample("pii_masked_total", {"entity": "PERSON"})
m.record_masked(None, {})
m.record_masked("", {"<PERSON_2>": "Иванов"})
check("пустой текст ведёт себя как отсутствие текста",
      sample("pii_masked_total", {"entity": "PERSON"}) - base, 1.0)

# --- pii_unresolved_tokens_total ---------------------------------------------
base = sample("pii_unresolved_tokens_total")
m.record_unresolved(0)
check("unresolved нулём не растит метрику",
      sample("pii_unresolved_tokens_total") - base, 0.0)
m.record_unresolved(4)
m.record_unresolved(1)
check("unresolved суммирует остатки",
      sample("pii_unresolved_tokens_total") - base, 5.0)
m.record_unresolved(-2)
check("отрицательное счётчиком не считается",
      sample("pii_unresolved_tokens_total") - base, 5.0)

# --- pii_fail_open_total и pii_requests_total{result} ------------------------
base_fo = sample("pii_fail_open_total")
m.record_fail_open()
m.record_fail_open()
check("fail-open инкрементируется (главная метрика алерта)",
      sample("pii_fail_open_total") - base_fo, 2.0)

base = sample("pii_requests_total", {"result": "masked"})
base_fo = sample("pii_requests_total", {"result": "fail_open"})
base_bl = sample("pii_requests_total", {"result": "blocked"})
m.record_request("masked")
m.record_request("fail_open")
m.record_request("blocked")
m.record_request("masked")
check("исходы запроса считаются по лейблу result раздельно",
      (sample("pii_requests_total", {"result": "masked"}) - base,
       sample("pii_requests_total", {"result": "fail_open"}) - base_fo,
       sample("pii_requests_total", {"result": "blocked"}) - base_bl),
      (2.0, 1.0, 1.0))

# --- исходы нового окна fail-open: warmup / wait / retries --------------------
base_wu = sample("pii_warmup_total", {"result": "ok"})
base_wut = sample("pii_warmup_total", {"result": "timeout"})
m.record_warmup("ok")
m.record_warmup("timeout")
m.record_warmup("timeout")
check("исходы прогрева считаются по лейблу result",
      (sample("pii_warmup_total", {"result": "ok"}) - base_wu,
       sample("pii_warmup_total", {"result": "timeout"}) - base_wut),
      (1.0, 2.0))

base_w = sample("pii_wait_total", {"result": "ready"})
base_wt = sample("pii_wait_total", {"result": "timeout"})
m.record_wait("ready")
m.record_wait("timeout")
check("ожидания готовности считаются по лейблу result",
      (sample("pii_wait_total", {"result": "ready"}) - base_w,
       sample("pii_wait_total", {"result": "timeout"}) - base_wt),
      (1.0, 1.0))

base_r = sample("pii_analyze_retries_total")
m.record_retry()
m.record_retry()
m.record_retry()
check("ретраи анализа копятся без лейблов",
      sample("pii_analyze_retries_total") - base_r, 3.0)

# --- pii_analyze_seconds -----------------------------------------------------
base_count = sample("pii_analyze_seconds_count")
base_sum = sample("pii_analyze_seconds_sum")
m.observe_analyze(0.1)
m.observe_analyze(0.3)
m.observe_analyze(-1.0)  # мусорное значение игнорируем
check("гистограмма копит count",
      sample("pii_analyze_seconds_count") - base_count, 2.0)
check("гистограмма копит sum",
      round(sample("pii_analyze_seconds_sum") - base_sum, 6), 0.4)


# Корзину проверяем по экспозиции: имена выборок договорные, и у заглушки,
# и у prometheus_client они называются одинаково.
exposition = m.render_metrics()
needle = "pii_analyze_seconds_count" in exposition
needle_fo = "pii_fail_open_total" in exposition
needle_masked = 'entity="PERSON"' in exposition
needle_req = 'result="fail_open"' in exposition
needle_hist = "pii_analyze_seconds_bucket" in exposition and \
    'le="+Inf"' in exposition
check("экспозиция содержит имя счётчика маскировки и лейбл", needle_masked, True)
check("экспозиция содержит fail_open и histogram-выборки",
      (needle_fo, needle_hist, needle), (True, True, True))
check("экспозиция содержит исход fail_open", needle_req, True)

print(f"\n{counter['passed']}/{counter['total']} проверок пройдено "
      f"(backend={m._BACKEND})")
sys.exit(0 if counter["passed"] == counter["total"] else 1)
