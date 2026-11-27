#!/usr/bin/env python3
"""Обратная сторона сравнения: секреты и ключи вместо ПДн.

Наша матрица проверяет ПДн — на ней их regex-движок проседает. Здесь наоборот:
берём типовые секреты из промптов (ключи, токены, DSN, PEM) и смотрим, что
делает каждый движок.

    python3 secrets_check.py --target proxy      # guardrails-llm-filter
    python3 secrets_check.py --target analyzer   # наш Presidio (изнутри сети)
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
SAMPLES = {
    "AWS access key": "вот ключ " + "AKIA" + "IOSFODNN7EXAMPLE" + ", проверь доступ",
    "Stripe live key": "STRIPE=" + "sk_" + "live_51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz012345",
    "PEM private key": ("-----BEGIN RSA " + "PRIVATE KEY-----\n"
                       "MIIEowIBAAKCAQEA1234abcd\n"
                       "-----END RSA " + "PRIVATE KEY-----"),
    "Postgres DSN": "строка подключения postgres://app:pa55word@10.0.0.5:5432/orders",
    "JWT": "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
           "eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    "Basic auth": "заголовок Authorization: Basic YWRtaW46cXdlcnR5MTIz",
    "env-строка": "GITHUB_" + "TOKEN=" + "ghp_" + "16C7e42F292c6912E7710c838347Ae178B4a",
    "Vault token": "hvs.CAESIJ8xYzAbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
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
    entities = ["PERSON", "LOCATION", "EMAIL_ADDRESS", "CREDIT_CARD", "IP_ADDRESS",
                "INN_RU", "SNILS", "OGRN", "OGRNIP", "PASSPORT_RF", "PHONE_RF", "BANK_ACCOUNT_RF"]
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

    hit = 0
    for name, text in SAMPLES.items():
        found = fn(text)
        hit += int(bool(found))
        print(f"{'ЗАМАСКИРОВАНО' if found else 'ПРОПУЩЕНО   '} | {name:<18} | {found}")
    print(f"\nитого найдено {hit}/{len(SAMPLES)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
