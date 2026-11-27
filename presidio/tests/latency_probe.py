#!/usr/bin/env python3
"""Замер задержки анализатора (p50) на типовом тексте ~2 КБ."""

import json
import statistics
import time
import urllib.request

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
]


def post(url, payload):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read().decode())


def main() -> None:
    timings = []
    detections = 0
    for _ in range(5):
        started = time.monotonic()
        res = post("http://presidio-analyzer:3000/analyze",
                   {"text": TEXT, "language": "ru", "entities": ENTITIES})
        timings.append(time.monotonic() - started)
        detections = len(res)
    print(f"chars={len(TEXT)} detections={detections} "
          f"p50={statistics.median(timings):.3f}s max={max(timings):.3f}s")


if __name__ == "__main__":
    main()
