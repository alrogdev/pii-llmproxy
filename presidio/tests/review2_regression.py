#!/usr/bin/env python3
"""Регрессия по находкам второго ревью (analyzer-only)."""

import json
import urllib.request

ANALYZER = "http://presidio-analyzer:3000"
ENTITIES = [
    "PERSON", "LOCATION", "EMAIL_ADDRESS", "CREDIT_CARD", "IP_ADDRESS", "INN_RU",
    "SNILS", "OGRN", "OGRNIP", "PASSPORT_RF", "PHONE_RF", "BANK_ACCOUNT_RF",
]


def analyze(text):
    req = urllib.request.Request(
        f"{ANALYZER}/analyze",
        data=json.dumps({"text": text, "language": "ru", "entities": ENTITIES}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read().decode())


def masked_chars(text, res):
    covered = [False] * len(text)
    for item in res:
        for i in range(item["start"], item["end"]):
            covered[i] = True
    return covered


def cells_masked(text, res):
    """Все цифры/буквы в ячейках таблицы должны быть покрыты спанами."""
    covered = masked_chars(text, res)
    missing = [ch for i, ch in enumerate(text) if ch.isalnum() and not covered[i]]
    return missing


CASES = [
    ("H1 карта по ячейкам", "|4111|1111|1111|1111|",
     lambda t, r: not cells_masked(t, r)),
    ("H1 адрес по ячейкам", "|г. Москва, ул. Тверская,|д. 1, кв. 5|",
     lambda t, r: not cells_masked(t, r)),
    ("H1 латиница по ячейкам", "|Ivan|Petr|Sergeevich|",
     lambda t, r: not cells_masked(t, r)),
    ("L8 спан начинается на '|'", "||Иванов Пётр|",
     lambda t, r: any(x["entity_type"] == "PERSON" for x in r)),
    ("M2 счёт в PLN", "счёт 40817985000000000001",
     lambda t, r: any(x["entity_type"] == "BANK_ACCOUNT_RF" for x in r)),
    ("M2 счёт в UAH", "счёт 40817980000000000001",
     lambda t, r: any(x["entity_type"] == "BANK_ACCOUNT_RF" for x in r)),
    ("M3 счёт по разрядам (пробелы)", "р/с 40817 810 1234 5678 9012",
     lambda t, r: any(x["entity_type"] == "BANK_ACCOUNT_RF" for x in r)),
    ("M3 счёт по разрядам (дефисы)", "р/с 40817-810-1-23456789012",
     lambda t, r: any(x["entity_type"] == "BANK_ACCOUNT_RF" for x in r)),
    ("M4 два ИНН в одном блоке", "770 708 3893 5001 0073 2259",
     lambda t, r: sum(x["entity_type"] == "INN_RU" for x in r) >= 2),
    ("контроль: не счёт", "Заказ 12345678901234567890",
     lambda t, r: not any(x["entity_type"] == "BANK_ACCOUNT_RF" for x in r)),
    ("контроль: неизвестная валюта без контекста", "40817777000000000001",
     lambda t, r: not any(x["entity_type"] == "BANK_ACCOUNT_RF" for x in r)),
]


def main() -> int:
    passed = 0
    for name, text, check in CASES:
        res = analyze(text)
        ok = bool(check(text, res))
        passed += ok
        detail = ", ".join(f"{x['entity_type']}={text[x['start']:x['end']]!r}" for x in res) or "—"
        print(f"[{'OK  ' if ok else 'FAIL'}] {name}\n        {detail}")
    print(json.dumps({"passed": passed, "total": len(CASES)}))
    return 0 if passed == len(CASES) else 1


if __name__ == "__main__":
    raise SystemExit(main())
