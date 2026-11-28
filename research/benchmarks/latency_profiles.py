#!/usr/bin/env python3
"""L1: латентность профилей на типовом тексте ~2 КБ (последовательно, warm).

Запуск внутри контейнера litellm. Адрес анализатора — ANALYZER_URL.
Прогрев: 5 запросов до замера (исключаем cold-start); замер: 100 запросов.
Cold-start отдельно: latency_coldstart.py.
"""

import json
import os
import time
import urllib.request

ANALYZER = os.environ.get("ANALYZER_URL", "http://presidio-analyzer:3000")
N = int(os.environ.get("N", "100"))

TEXT = (
    "Клиент: Иванов Пётр Сергеевич, паспорт 4505 678901, ИНН 7707083893, "
    "СНИЛС 112-233-445 95, телефон +7 (495) 500-55-50, почта ivanov@example.com, "
    "карта 4111 1111 1111 1111, счёт 40702810100000000001, ОГРН 1027700132195, "
    "ОГРНИП 304500116000157, адрес: г. Москва, ул. Тверская, д. 1. "
    "Дополнительный текст для объёма. "
) * 6

ENTITIES = [
    "PERSON", "LOCATION", "EMAIL_ADDRESS", "CREDIT_CARD", "IP_ADDRESS", "INN_RU",
    "SNILS", "OGRN", "OGRNIP", "PASSPORT_RF", "PHONE_RF", "BANK_ACCOUNT_RF",
    "KPP", "ORGANIZATION", "API_KEY", "SECRET_TOKEN", "DB_DSN", "PRIVATE_KEY",
    "ENCODED_BLOB",
]


def post(profile):
    payload = {"text": TEXT, "language": "ru", "entities": ENTITIES}
    if profile != "max":
        payload["profile"] = profile
    req = urllib.request.Request(
        f"{ANALYZER}/analyze", data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    t0 = time.monotonic()
    with urllib.request.urlopen(req, timeout=120) as r:
        body = json.loads(r.read().decode())
    return time.monotonic() - t0, len(body), r.headers.get("X-Ner-Invoked")


def percentile(sorted_values, q):
    idx = min(len(sorted_values) - 1, int(round(q / 100.0 * (len(sorted_values) - 1))))
    return sorted_values[idx]


def main():
    print(f"chars={len(TEXT)} ({len(TEXT.encode())} bytes)")
    out = {}
    for profile in ("max", "fast", "balanced"):
        for _ in range(5):  # прогрев
            post(profile)
        latencies, spans, ner = [], 0, 0
        for _ in range(N):
            dt, n_spans, ner_used = post(profile)
            latencies.append(dt)
            spans = n_spans
            ner += bool(ner_used)
        lat_sorted = sorted(latencies)
        out[profile] = {
            "p50_ms": percentile(lat_sorted, 50) * 1000,
            "p95_ms": percentile(lat_sorted, 95) * 1000,
            "mean_ms": sum(latencies) / len(latencies) * 1000,
            "min_ms": lat_sorted[0] * 1000,
            "n": N,
            "spans": spans,
            "ner_share": ner / N,
        }
        print(f"{profile:9s} p50={out[profile]['p50_ms']:7.1f}мс "
              f"p95={out[profile]['p95_ms']:7.1f}мс "
              f"mean={out[profile]['mean_ms']:7.1f}мс "
              f"spans={spans} ner={out[profile]['ner_share']:.0%}")
    path = os.environ.get("OUT", "/tmp/latency_profiles.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"chars": len(TEXT), "profiles_2kb": out,
                   "analyzer": ANALYZER, "n": N}, f, ensure_ascii=False, indent=1)
    print(f"результат: {path}")


main()
