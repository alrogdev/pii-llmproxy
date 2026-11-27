#!/usr/bin/env python3
"""Регрессия по находкам ревью GLM-5.3 (analyzer-only, без вызова модели)."""

import json
import urllib.request

ANALYZER = "http://presidio-analyzer:3000"
ENTITIES = [
    "PERSON", "LOCATION", "EMAIL_ADDRESS", "CREDIT_CARD", "IP_ADDRESS", "INN_RU",
    "SNILS", "OGRN", "OGRNIP", "PASSPORT_RF", "PHONE_RF", "BANK_ACCOUNT_RF",
]

# (кейс, текст, проверка)
CASES = [
    ("H1 частичное перекрытие: хвост не виден",
     "г. Тула, стр. 770 708 3893",
     lambda t, r: _covered_from(r, t.rindex("3893"))),
    ("H2 ИНН после цифры с пробелом",
     "1 770 708 3893",
     lambda t, r: any(x["entity_type"] == "INN_RU" for x in r)),
    ("H2 ИНН в заказе",
     "Заказ №5 5001 0073 2259",
     lambda t, r: any(x["entity_type"] == "INN_RU" for x in r)),
    ("H3 техно-термины не маскируются",
     "Используйте Docker Compose на Linux сервере",
     lambda t, r: not any(x["entity_type"] in ("PERSON", "LOCATION") for x in r)),
    ("H3 Django не PERSON",
     "Обновите Python до 3.12, затем Django и PostgreSQL",
     lambda t, r: not any(t[x["start"]:x["end"]] == "Django" for x in r)),
    ("M6 спан не выходит за ячейку",
     "|Иванов Петр Сергеевич|ул. Ленина 10|",
     lambda t, r: all("|" not in t[x["start"]:x["end"]] for x in r)),
    ("M6 ФИО в ячейке найдено",
     "|Иванов Петр Сергеевич|ул. Ленина 10|",
     lambda t, r: any(x["entity_type"] == "PERSON" for x in r)),
    ("M8 СНИЛС не поглощён адресом",
     "5 112 233 445 95 в деле",
     lambda t, r: any(x["entity_type"] == "SNILS" for x in r)),
    ("M8 цифры адресом не маскируются",
     "стр. 12 770 708 3893 в реестре",
     lambda t, r: any(x["entity_type"] == "INN_RU" for x in r)),
    ("M7 телефон в колонке таблицы",
     "| ФИО | Телефон |\n|---|---|\n| Иванов Пётр | 495 500-55-50 |",
     lambda t, r: any(x["entity_type"] == "PHONE_RF" for x in r)),
    ("M7 факс",
     "тел. 495 500-55-50, факс 812 123-45-67",
     lambda t, r: sum(x["entity_type"] == "PHONE_RF" for x in r) >= 2),
]


def _covered_from(results, position):
    """Символ на позиции position должен попадать в какой-то спан."""
    return any(x["start"] <= position < x["end"] for x in results)


def analyze(text):
    req = urllib.request.Request(
        f"{ANALYZER}/analyze",
        data=json.dumps({"text": text, "language": "ru", "entities": ENTITIES}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read().decode())


def main() -> int:
    passed = 0
    for name, text, check in CASES:
        res = analyze(text)
        ok = bool(check(text, res))
        passed += ok
        detail = ", ".join(
            f"{x['entity_type']}={text[x['start']:x['end']]!r}" for x in res
        ) or "—"
        print(f"[{'OK  ' if ok else 'FAIL'}] {name}\n        {detail}")
    print(json.dumps({"passed": passed, "total": len(CASES)}))
    return 0 if passed == len(CASES) else 1


if __name__ == "__main__":
    raise SystemExit(main())
