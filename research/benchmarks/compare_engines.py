#!/usr/bin/env python3
"""Прогон нашей матрицы распознавания через движок guardrails-llm-filter.

Сравниваем не «кто лучше вообще», а как их regex-движок справляется с теми же
62 фразами, на которых мы проверяем свой Presidio-конвейер.

Как работает: запрос уходит в их прокси, эхо-апстрим возвращает тело в base64,
мы декодируем и считаем плейсхолдеры `<FIO_1>`, `<EMAIL_1>` и т.д., затем
переводим их типы в наши имена сущностей.

Запуск (на хосте, где поднят docker-compose.compare.yml):
    python3 compare_engines.py [--proxy http://127.0.0.1:18080]
"""

from __future__ import annotations

import argparse
import base64
import collections
import json
import re
import sys
import urllib.request

sys.path.insert(0, ".")
from test_matrix import CASES  # noqa: E402  — наша матрица, источник истины

# их типы плейсхолдеров → наши имена сущностей
MAP = {
    "FIO": "PERSON",
    "PHONE_RU": "PHONE_RF",
    "EMAIL": "EMAIL_ADDRESS",
    "INN_PERSON": "INN_RU",
    "INN_ORG": "INN_RU",
    "SNILS": "SNILS",
    "OGRN": "OGRN",
    "OGRNIP": "OGRNIP",
    "PASSPORT_RF": "PASSPORT_RF",
    "CREDIT_CARD": "CREDIT_CARD",
    "ADDRESS": "LOCATION",
    "IPV4": "IP_ADDRESS",
    "IPV6": "IP_ADDRESS",
}

PLACEHOLDER = re.compile(r"<([A-Z_0-9]+?)_\d+>")


def send(proxy: str, text: str) -> str:
    body = json.dumps({
        "model": "echo",
        "messages": [{"role": "user", "content": text}],
    }).encode()
    req = urllib.request.Request(
        f"{proxy}/v1/chat/completions", data=body,
        headers={"Content-Type": "application/json", "Authorization": "Bearer test"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        payload = json.loads(resp.read().decode())
    masked = base64.b64decode(payload["choices"][0]["message"]["content"]).decode()
    # внутри base64 лежит JSON запроса — достаём только текст сообщений
    try:
        inner = json.loads(masked)
        return " ".join(m.get("content", "") for m in inner.get("messages", []))
    except (ValueError, AttributeError):
        return masked


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default="http://127.0.0.1:18080")
    ap.add_argument("--json-out", default="compare_result.json")
    args = ap.parse_args()

    rows = []
    for category, name, text, expected in CASES:
        try:
            masked = send(args.proxy, text)
        except Exception as exc:  # noqa: BLE001
            rows.append({"category": category, "name": name, "error": str(exc)})
            continue

        got: collections.Counter = collections.Counter()
        unknown = []
        for ph in PLACEHOLDER.findall(masked):
            entity = MAP.get(ph)
            if entity:
                got[entity] += 1
            else:
                unknown.append(ph)

        ok = dict(got) == dict(expected)
        rows.append({
            "category": category, "name": name, "ok": ok,
            "expected": expected, "got": dict(got),
            "unknown_placeholders": unknown, "masked": masked[:200],
        })

    by_cat = collections.defaultdict(lambda: [0, 0])
    for row in rows:
        if "error" in row:
            continue
        by_cat[row["category"]][1] += 1
        by_cat[row["category"]][0] += int(row["ok"])

    passed = sum(1 for r in rows if r.get("ok"))
    print(f"ИТОГО: {passed}/{len(rows)}\n")
    print(f"{'категория':<12} {'пройдено':>9}")
    for cat, (ok, total) in sorted(by_cat.items()):
        print(f"{cat:<12} {ok:>4}/{total:<4}")

    fails = [r for r in rows if not r.get("ok") and "error" not in r]
    if fails:
        print("\nПРОВАЛЫ:")
        for r in fails:
            print(f"  [{r['category']}] {r['name']}: ожидалось {r['expected']}, "
                  f"получено {r['got']}"
                  + (f", неизвестные {r['unknown_placeholders']}" if r['unknown_placeholders'] else ""))

    with open(args.json_out, "w", encoding="utf-8") as fh:
        json.dump({"passed": passed, "total": len(rows), "rows": rows}, fh,
                  ensure_ascii=False, indent=1)
    print(f"\nдетали: {args.json_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
