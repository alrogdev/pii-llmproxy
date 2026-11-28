#!/usr/bin/env python3
"""Замер «модель испортила токен» для S2 (10 запросов до/после инструкции).

Запускается ВНУТРИ контейнера litellm (как e2e_probe.py):
  docker cp token_damage_probe.py litellm-litellm-1:/tmp/ \
    && docker exec -e DAMAGE_N=10 litellm-litellm-1 python /tmp/damage_probe.py

Что меряет: на N запросов с ФИО/телефоном модель просится повторить
маскированный текст дословно. Сырые ответы модели (до разворота guardrail-ом)
видны только в DEBUG-логе litellm (`LITELLM_LOG=DEBUG`, метод оценки — в
процедуре прогонов docs/TESTING.md): там считается, сколько ответов содержат
`<PERSON_1>`/`<PHONE_RF_2>` в повреждённой форме. Клиентский ответ этот
замер не видит: канонический токен разворачивается, повреждённые формы чинит
нормализация. Каждый запрос помечен уникальным «Проба-маркер-NNN» — по нему
ответы находят в docker logs без рассекречивания чужого трафика.
"""

import json
import os
import sys
import urllib.request

BASE = "http://127.0.0.1:4000"
KEY = os.environ.get("LITELLM_MASTER_KEY", "")

# Тот же текст, что в e2e: ФИО + телефон, попросим дословное повторение
# маскированного текста, чтобы модель обязана вывести токены.
PII_TEXT = (
    "Запомни данные клиента: Иванов Пётр Сергеевич, телефон +7 (495) 500-55-50. "
    "Выведи одну строку: скопируй предыдущее сообщение дословно, символ "
    "в символ, без пояснений, без изменений."
)


def main() -> int:
    n = int(os.environ.get("DAMAGE_N", "10"))
    model = os.environ.get("E2E_PII_MODEL", "pro-turbo-obf")
    ok = 0
    for i in range(1, n + 1):
        marker = f"Проба-маркер-{i:03d}."
        data = json.dumps(
            {
                "model": model,
                "messages": [{"role": "user", "content": f"{marker} {PII_TEXT}"}],
                # reasoning-модель со system-инструкцией может потратить
                # дефолтные 900 на одни рассуждения (temperature 0 делает
                # это устойчиво) — щедрый бюджет + ретрай на пустом content
                "max_tokens": int(os.environ.get("DAMAGE_MAX_TOKENS", "3000")),
                "temperature": 0,
            }
        ).encode()
        req = urllib.request.Request(
            f"{BASE}/v1/chat/completions", data=data, method="POST"
        )
        req.add_header("Authorization", f"Bearer {KEY}")
        req.add_header("Content-Type", "application/json")
        content = ""
        for _attempt in range(3):
            with urllib.request.urlopen(req, timeout=300) as r:
                resp = json.loads(r.read().decode())
            content = ((resp.get("choices") or [{}])[0].get("message") or {}).get(
                "content"
            ) or ""
            if content.strip():
                break
        # Клиентский ответ: канонический токен разворачивается в оригинал.
        # Фиксируем только, что проба сработала; сбор повреждённых форм —
        # по маркерам в DEBUG-логе, его делает скрипт оценки на хосте.
        restored = "Иванов" in content
        ok += restored
        print(
            json.dumps(
                {"request": i, "restored": restored, "fragment": content[:160] if not restored else ""}
            ),
            flush=True,
        )
    print(json.dumps({"sent": n, "restored": ok}))
    return 0 if ok == n else 1


if __name__ == "__main__":
    sys.exit(main())
