#!/usr/bin/env python3
"""Прямая проверка Presidio Analyzer/Anonymizer на тестовом наборе ПДн.

Проверяет: все ожидаемые типы находятся, спаны не пересекаются
(пересечение ломает нумерованные токены LiteLLM), анонимизатор возвращает текст.
"""

import json
import urllib.error
import urllib.request

ANALYZER = "http://presidio-analyzer:3000"
ANONYMIZER = "http://presidio-anonymizer:3000"

SAMPLES = {
    "full": (
        "Клиент: Иванов Пётр Сергеевич, паспорт 4505 678901, ИНН 7707083893, "
        "СНИЛС 112-233-445 95, телефон +7 (495) 500-55-50, почта ivanov@example.com, "
        "карта 4111 1111 1111 1111, счёт 40702810100000000001, ОГРН 1027700132195, ОГРНИП 304500116000157, "
        "адрес: г. Москва, ул. Тверская, д. 1, IP 192.0.2.10"
    ),
    "clean": "Собери план релиза на следующую неделю и оцени риски по срокам.",
    "numbers": "Артикул 1234567890, заказ 987654321, сумма 1000000000, дата 27.11.2026.",
}

ENTITIES = [
    "PERSON", "LOCATION", "EMAIL_ADDRESS", "CREDIT_CARD", "IP_ADDRESS",
    "INN_RU", "SNILS", "OGRN", "OGRNIP", "PASSPORT_RF", "PHONE_RF", "BANK_ACCOUNT_RF",
]

EXPECTED = {
    "PERSON", "LOCATION", "EMAIL_ADDRESS", "CREDIT_CARD", "IP_ADDRESS",
    "INN_RU", "SNILS", "OGRN", "OGRNIP", "PASSPORT_RF", "PHONE_RF", "BANK_ACCOUNT_RF",
}


def post(url, payload):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return {"HTTP": e.code, "body": e.read().decode()[:600]}


def analyze(text):
    return post(f"{ANALYZER}/analyze", {"text": text, "language": "ru", "entities": ENTITIES})


def find_overlaps(results):
    spans = sorted((r["start"], r["end"], r["entity_type"]) for r in results)
    bad = []
    for prev, cur in zip(spans, spans[1:]):
        if cur[0] < prev[1]:
            bad.append((prev, cur))
    return bad


def main() -> int:
    ok = True
    detected = set()

    for name, text in SAMPLES.items():
        res = analyze(text)
        if not isinstance(res, list):
            print(f"[FAIL] {name}: {res}")
            ok = False
            continue
        entities = ", ".join(
            f"{r['entity_type']}({r['score']:.2f})=\"{text[r['start']:r['end']]}\""
            for r in sorted(res, key=lambda x: x["start"])
        )
        print(f"[{name}] {entities or 'нет детекций'}")
        if name == "full":
            detected = {r["entity_type"] for r in res}
        overlaps = find_overlaps(res)
        if overlaps:
            print(f"[FAIL] {name}: пересекающиеся спаны {overlaps}")
            ok = False
        if name == "clean" and res:
            print(f"[WARN] {name}: ложные срабатывания на чистом тексте: {res}")

    missing = sorted(EXPECTED - detected)
    print("detected:", sorted(detected))
    print("missing:", missing)
    if missing:
        ok = False

    res = analyze(SAMPLES["full"])
    anon = post(f"{ANONYMIZER}/anonymize", {"text": SAMPLES["full"], "analyzer_results": res})
    text = anon.get("text") if isinstance(anon, dict) else None
    print("anonymized:", (text or str(anon))[:400])
    if not text:
        ok = False

    print("RESULT:", "OK" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
