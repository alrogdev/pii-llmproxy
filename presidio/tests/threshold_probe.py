#!/usr/bin/env python3
"""Что даёт порог BANK_ACCOUNT_RF: замер score на реальных формулировках."""

import json
import urllib.request

ANALYZER = "http://presidio-analyzer:3000"

CASES = [
    ("голый номер", "40702810100000000001"),
    ("заказ", "Заказ 40702810100000000003"),
    ("артикул", "Артикул 12345678901234567890"),
    ("р/с рядом", "р/с 40702810100000000001"),
    ("слово «счёт»", "счёт 40702810100000000001"),
    ("«расчётный счёт»", "расчётный счёт 40702810100000000001"),
    ("реквизиты в таблице", "| Реквизиты | 40702810100000000001 |"),
    ("контекст через 3 слова", "счёт клиента открыт: 40702810100000000001"),
    ("20 цифр в тексте письма", "переведите на 40702810100000000001 сегодня"),
]


def analyze(text):
    req = urllib.request.Request(
        f"{ANALYZER}/analyze",
        data=json.dumps({"text": text, "language": "ru", "entities": ["BANK_ACCOUNT_RF"]}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode())


def main() -> None:
    for name, text in CASES:
        res = analyze(text)
        detail = ", ".join(f"{x['score']:.2f}" for x in res) or "не найдено"
        masked_03 = any(x["score"] >= 0.3 for x in res)
        masked_04 = any(x["score"] >= 0.4 for x in res)
        print(f"{name:28s} score={detail:20s} при 0.3: {'маскируется' if masked_03 else '—':11s} "
              f"при 0.4: {'маскируется' if masked_04 else '—'}")


if __name__ == "__main__":
    main()
