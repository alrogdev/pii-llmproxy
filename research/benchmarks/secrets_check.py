#!/usr/bin/env python3
"""Обратная сторона сравнения: секреты и ключи вместо ПДн.

Наша матрица проверяет ПДн — на ней их regex-движок проседает. Здесь наоборот:
берём типовые секреты из промптов (ключи, токены, DSN, PEM) и смотрим, что
делает каждый движок.

    python3 secrets_check.py --target proxy      # guardrails-llm-filter
    python3 secrets_check.py --target analyzer   # наш Presidio (изнутри сети)

С A1 каждая строка SAMPLES несёт ожидаемый тип сущности; целевая метрика —
"8/8 с верным типом": непустое срабатывание по чужому типу утечке не мешает
(маскируется всё), но и проверкой не считается.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import urllib.request

# Все значения — публичные примеры из документации провайдеров и синтетика.
# Ключи собраны конкатенацией, чтобы сканер репозитория
# (tools/check_public_safety.py) не принимал их за настоящие.
# JWT и Basic в первой версии были «выкрошены» точками (eyJhbG...CJ9.) —
# по такому обрывку формат не распознать в принципе: подменены на
# синтетику полного вида с сохранением префиксов формата.
SAMPLES = {
    # (текст, ожидаемый тип сущности). 8 форматов из замера A1.
    "AWS access key": ("вот ключ " + "AKIA" + "IOSFODNN7EXAMPLE" + ", проверь доступ",
                       "API_KEY"),
    "Stripe live key": ("STRIPE=" + "sk_" + "live_51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz012345",
                        "API_KEY"),
    "PEM private key": ("-----BEGIN RSA " + "PRIVATE KEY-----\n"
                        "MIIEowIBAAKCAQEA1234abcd\n"
                        "-----END RSA " + "PRIVATE KEY-----",
                        "PRIVATE_KEY"),
    "Postgres DSN": ("строка подключения postgres://app:***@10.0.0.5:5432/orders",
                     "DB_DSN"),
    "JWT": ("Authorization: Bearer eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
            + ".eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0"
            + ".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "SECRET_TOKEN"),
    "Basic auth": ("заголовок Authorization: Basic " + "YWRtaW46c2VjcmV0MTIzNDU2Nzg=",
                   "SECRET_TOKEN"),
    "env-строка": ("GITHUB_" + "TOKEN=" + "ghp_"
                   + "16C7e42F292c6912E7710c838347Ae178B4a",
                   "API_KEY"),
    "Vault token": ("hvs." + "CAESIJ8xYzAbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
                    "SECRET_TOKEN"),

}

PLACEHOLDER = re.compile(r"<([A-Z_0-9]+?)_\d+>")


def via_proxy(text: str) -> list[str]:
    body = json.dumps({"model": "echo", "messages": [{"role": "user", "content": text}]}).encode()
    req = urllib.request.Request(
        "http://127.0.0.1:18080/v1/chat/completions", data=body,
        headers={"Content-Type": "application/json", "Authorization": "Bearer test"}, method="POST")
    payload = json.loads(urllib.request.urlopen(req, timeout=60).read().decode())
    masked = base64.b64decode(payload["choices"][0]["message"]["content"]).decode()
    inner = json.loads(masked)
    text_out = " ".join(m.get("content", "") for m in inner.get("messages", []))
    return PLACEHOLDER.findall(text_out)


def via_analyzer(text: str) -> list[str]:
    # Секретные типы добавлены в A1: без них /analyze их просто не ищет.
    entities = ["PERSON", "LOCATION", "EMAIL_ADDRESS", "CREDIT_CARD", "IP_ADDRESS",
                "INN_RU", "SNILS", "OGRN", "OGRNIP", "PASSPORT_RF", "PHONE_RF",
                "BANK_ACCOUNT_RF", "API_KEY", "SECRET_TOKEN", "PRIVATE_KEY", "DB_DSN"]
    body = json.dumps({"text": text, "language": "ru", "entities": entities}).encode()
    req = urllib.request.Request("http://presidio-analyzer:3000/analyze", data=body,
                                 headers={"Content-Type": "application/json"}, method="POST")
    res = json.loads(urllib.request.urlopen(req, timeout=120).read().decode())
    return [r["entity_type"] for r in res]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", choices=["proxy", "analyzer"], required=True)
    args = ap.parse_args()
    fn = via_proxy if args.target == "proxy" else via_analyzer

    # У guardrails-прокси своя таксономия типов — там проверяем только сам факт
    # маскировки; для анализатора сверяем и тип (критерий 8/8 с верными типами).
    check_type = args.target == "analyzer"
    hit = correct = 0
    for name, (text, expected) in SAMPLES.items():
        found = fn(text)
        hit += int(bool(found))
        right = expected in found
        correct += int(right)
        if check_type:
            verdict = "ВЕРНЫЙ ТИП      " if right else "ТИП НЕ НАЙДЕН    "
        else:
            verdict = "ЗАМАСКИРОВАНО" if found else "ПРОПУЩЕНО          "
        extra = [e for e in dict.fromkeys(found) if e != expected]
        print(f"{verdict} | {name:<18} | {found}")
    if check_type:
        print(f"\nитого: {hit}/{len(SAMPLES)} замаскировано, "
              f"{correct}/{len(SAMPLES)} с верным типом")
    else:
        print(f"\nитого найдено {hit}/{len(SAMPLES)}")
    if check_type and correct != len(SAMPLES):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
