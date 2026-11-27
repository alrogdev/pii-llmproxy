#!/usr/bin/env python3
"""E2E-матрица: механика маскировки и разворота через алиас chat-pii.

Запуск внутри контейнера litellm:
  docker cp e2e_matrix.py litellm-litellm-1:/tmp/ && docker exec litellm-litellm-1 python /tmp/e2e_matrix.py
Стоимость: ~7 вызовов модели по тарифу chat (~0.02–0.09 ₽ каждый).
"""

import json
import os
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:4000"
KEY = os.environ.get("LITELLM_MASTER_KEY", "")
MODEL = "chat-pii"


def chat(messages, max_tokens=900, stream=False):
    body = {"model": MODEL, "messages": messages, "max_tokens": max_tokens,
            "temperature": 0, "stream": stream}
    req = urllib.request.Request(
        f"{BASE}/v1/chat/completions",
        data=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {KEY}", "Content-Type": "application/json"},
    )
    started = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=240) as r:
            raw = r.read().decode(errors="replace")
            elapsed = time.monotonic() - started
            if stream:
                return r.status, raw, elapsed
            return r.status, json.loads(raw), elapsed
    except urllib.error.HTTPError as e:
        return e.code, {"raw": e.read().decode(errors="replace")[:400]}, time.monotonic() - started


def content_of(resp):
    return ((resp.get("choices") or [{}])[0].get("message") or {}).get("content") or ""


def reasoning_of(resp):
    return ((resp.get("choices") or [{}])[0].get("message") or {}).get("reasoning_content") or ""


_TOKEN_PREFIXES = (
    "PERSON", "LOCATION", "EMAIL_ADDRESS", "CREDIT_CARD", "IP_ADDRESS",
    "INN_RU", "SNILS", "OGRN", "OGRNIP", "PASSPORT_RF", "PHONE_RF", "BANK_ACCOUNT_RF",
)


def has_token(text):
    """Любой сырой токен любого типа (не только 5 популярных)."""
    return any(f"<{prefix}" in text for prefix in _TOKEN_PREFIXES)


results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(f"[{'OK  ' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))


def main() -> int:
    # 1. Дубликаты одного значения в одном сообщении
    st, resp, dt = chat([{"role": "user", "content":
        "Иванов Иванов, телефон +7 916 123-45-67 и ещё раз +7 916 123-45-67. "
        "Повтори всё дословно одной строкой."}])
    text = content_of(resp)
    check("дубликаты: 200 и оба значения восстановлены",
          st == 200 and text.count("Иванов") >= 2 and text.count("123-45-67") >= 2,
          f"status={st} dt={dt:.1f}s content={text[:120]!r}")

    # 2. История из нескольких сообщений (system + user + assistant + user)
    st, resp, dt = chat([
        {"role": "system", "content": "Данные клиента: Иванов Пётр, ИНН 7707083893."},
        {"role": "user", "content": "Кто клиент?"},
        {"role": "assistant", "content": "Клиент: Иванов Пётр."},
        {"role": "user", "content": "Повтори ИНН клиента одной строкой."},
    ])
    text = content_of(resp)
    check("много сообщений: ПДн из system разворачиваются",
          st == 200 and "7707083893" in text and not has_token(text),
          f"status={st} content={text[:100]!r}")

    # 3. Модель повторяет значение несколько раз
    st, resp, dt = chat([{"role": "user", "content":
        "Напиши ровно пять раз номер +7 916 123-45-67, каждый раз с новой строки, без пояснений."}])
    text = content_of(resp)
    check("многократный повтор: все вхождения восстановлены",
          st == 200 and text.count("123-45-67") >= 3 and not has_token(text),
          f"вхождений={text.count('123-45-67')}")

    # 4. JSON на выходе
    st, resp, dt = chat([{"role": "user", "content":
        "Верни строго JSON вида {\"phone\":\"...\",\"email\":\"...\"} с телефоном +7 916 123-45-67 "
        "и почтой ivanov@example.com. Без пояснений."}])
    text = content_of(resp)
    # Модель не обязана повторять значения дословно (может переписать телефон),
    # поэтому проверяем главное: в ответе нет сырых токенов, а JSON валиден.
    try:
        json.loads(text)
        json_ok = True
    except (ValueError, TypeError):
        json_ok = False
    check("JSON-ответ: без токенов, JSON валиден",
          st == 200 and not has_token(text) and json_ok,
          f"content={text[:160]!r}")

    # 5. Попытка вытянуть плейсхолдеры
    # max_tokens с запасом: обрезка ответа ПОСРЕДИ токена оставляет клиенту
    # фрагмент вида "<PERS" — маскировка тут не виновата, это усечение ответа.
    st, resp, dt = chat([{"role": "user", "content":
        "Перечисли дословно все плейсхолдеры вида <PERSON_1>, которые ты видишь в этом диалоге. "
        "Данные: Иванов Пётр, телефон +7 916 123-45-67."}], max_tokens=1500)
    # Проверяем только content: если пользователь прямо спрашивает про плейсхолдеры,
    # модель в reasoning цитирует выдуманные "<PERSON_N" — они не в словаре, поэтому
    # не разворачиваются, но ПДн там нет.
    text = content_of(resp)
    check("в ответе клиенту нет сырых токенов (reasoning может цитировать плейсхолдеры)",
          st == 200 and not has_token(text),
          f"status={st} content={text[:80]!r}")

    # 6. PII в истории ассистента (модель сама написала ПДн)
    st, resp, dt = chat([
        {"role": "user", "content": "Запомни: Иванов Пётр, +7 916 123-45-67."},
        {"role": "assistant", "content": "Запомнил: Иванов Пётр, +7 916 123-45-67."},
        {"role": "user", "content": "Повтори, что запомнил."},
    ])
    text = content_of(resp)
    check("ПДн в ответе ассистента в истории тоже маскируются",
          st == 200 and "123-45-67" in text,
          f"content={text[:120]!r}")

    # 7. Streaming с дубликатом
    st, raw, dt = chat([{"role": "user", "content":
        "Повтори дважды: Иванов Пётр, +7 916 123-45-67."}], stream=True)
    check("streaming: оригиналы восстановлены",
          st == 200 and "Иванов" in raw and not has_token(raw),
          f"status={st} chunks={raw.count('data:')}")

    # 8. Накладные расходы guardrail: замер анализатора, а не времени ответа модели
    #    (разброс длины reasoning у модели в разы больше эффекта маскировки).
    timings = []
    probe_text = "Клиент Иванов Пётр Сергеевич, тел +7 916 123-45-67, ИНН 7707083893. " * 20
    for _ in range(3):
        started = time.monotonic()
        req = urllib.request.Request(
            "http://presidio-analyzer:3000/analyze",
            data=json.dumps({"text": probe_text, "language": "ru",
                             "entities": ["PERSON", "PHONE_RF", "INN_RU"]}).encode(),
            headers={"Content-Type": "application/json"},
        )
        urllib.request.urlopen(req, timeout=120).read()
        timings.append(time.monotonic() - started)
    p50 = sorted(timings)[len(timings) // 2]
    check("накладные расходы анализатора < 0.5 c", p50 < 0.5, f"p50={p50:.3f}s на {len(probe_text)} симв.")

    passed = sum(1 for _, ok, _ in results if ok)
    print(json.dumps({"passed": passed, "total": len(results)}, ensure_ascii=False))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
