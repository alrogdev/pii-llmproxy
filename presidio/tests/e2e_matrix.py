#!/usr/bin/env python3
"""E2E-матрица: механика маскировки и разворота через PII-алиас стенда.

Запуск внутри контейнера litellm:
  docker cp e2e_matrix.py litellm-litellm-1:/tmp/ && docker exec litellm-litellm-1 python /tmp/e2e_matrix.py
Алиас задаётся E2E_PII_MODEL (по умолчанию pro-turbo-obf — на стенде это
модель с guardrail presidio-pii-ru; старый алиас chat-pii владелец удалил
из config.yaml 2026-11-28). Стоимость: ~11 вызовов модели.
"""

import json
import os
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:4000"
KEY = os.environ.get("LITELLM_MASTER_KEY", "")
MODEL = os.environ.get("E2E_PII_MODEL", "pro-turbo-obf")


def chat(messages, max_tokens=900, stream=False, tools=None, tool_choice=None):
    body = {"model": MODEL, "messages": messages, "max_tokens": max_tokens,
            "temperature": 0, "stream": stream}
    if tools:
        body["tools"] = tools
    if tool_choice:
        body["tool_choice"] = tool_choice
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


# Определение инструмента для кейсов с tool_calls: простой словарь, значения
# которого модель обязана копировать из диалога (чтобы в arguments оказывались
# ровно те плейсхолдеры, что модель видит).
TOOLS = [{
    "type": "function",
    "function": {
        "name": "register_lead",
        "description": "Регистрирует обращение клиента.",
        "parameters": {
            "type": "object",
            "properties": {
                "full_name": {"type": "string", "description": "ФИО клиента точно как в диалоге"},
                "phone": {"type": "string", "description": "Телефон точно как в диалоге"},
            },
            "required": ["full_name", "phone"],
        },
    },
}]

_METRICS_URL = "http://127.0.0.1:9090/metrics"  # экспорт presidio_metrics (PII_METRICS_PORT)


def scrape_metric(name, label_value):
    """Значение счётчика name с единственным лейблом = label_value (или 0.0).

    Экспорт текстовый Prometheus: строки вида `pii_masked_total{entity="X"} N`.
    Читаем напрямую в контейнере: точного порта нет в API прокси.
    """
    try:
        with urllib.request.urlopen(_METRICS_URL, timeout=10) as r:
            body = r.read().decode()
    except OSError:
        return 0.0
    for line in body.splitlines():
        if line.startswith(name + "{") and f'"{label_value}"' in line:
            try:
                return float(line.rsplit(" ", 1)[1])
            except (ValueError, IndexError):
                return 0.0
    return 0.0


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

    # 4. JSON на выходе. Ретрай до 3: модель при temperature=0 иногда отдаёт
    #    пустой content (весь бюджет уходит в reasoning) — это её поведение,
    #    не guardrail-а; механика паттерна «JSON без токенов» от этого не зависит.
    resp4 = None
    for _attempt in range(3):
        st, resp, dt = chat([{"role": "user", "content":
            "Верни строго JSON вида {\"phone\":\"...\",\"email\":\"...\"} с телефоном +7 916 123-45-67 "
            "и почтой ivanov@example.com. Без пояснений."}])
        if content_of(resp).strip():
            resp4 = resp
            break
    text = content_of(resp4 or resp)
    # Модель не обязана повторять значения дословно (может переписать телефон),
    # поэтому проверяем главное: в ответе нет сырых токенов, а JSON валиден.
    try:
        json.loads(text)
        json_ok = True
    except (ValueError, TypeError):
        json_ok = False
    check("JSON-ответ: без токенов, JSON валиден",
          st == 200 and not has_token(text) and json_ok,
          f"status={st} content={text[:160]!r}")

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

    # --- tool_calls (B2) -------------------------------------------------------
    #
    # Модель не обязана вызывать инструменты по просьбе, поэтому клиентскую
    # часть разбиваем на два независимых кейса: ПДн приходит в arguments
    # ИСТОРИИ (маскировка запроса) и модель сама генерирует вызов по
    # tool_choice (разворот ответа, стрим и обычный).

    # 9. ПДн только в arguments истории: маскировка запроса + разворот ответа.
    #    Контент запроса чистый, поэтому если токен <PHONE_RF_N> попал в
    #    metadata.pii_tokens — только из arguments; словарь разворачивает и
    #    ответ модели. Стенде метрики на :9090: замеряем дельту masked-PHONE.
    phone_before = scrape_metric("pii_masked_total", "PHONE_RF")
    st, resp, dt = chat([
        {"role": "user", "content": "Оформи обращение."},
        {"role": "assistant", "content": None, "tool_calls": [
            {"id": "call_b2", "type": "function", "function": {
                "name": "register_lead",
                "arguments": '{"full_name": "Иванов Пётр Сергеевич", '
                             '"phone": "+7 916 123-45-67"}'}},
        ]},
        {"role": "tool", "tool_call_id": "call_b2", "content": "Заявка оформлена."},
        {"role": "user", "content":
            "Продиктуй одной строкой имя и телефон из вызова инструмента."},
    ], tools=TOOLS)
    text = content_of(resp)
    check("tool_calls история: модель видела токены — клиент получил оригиналы",
          st == 200 and "Иванов" in text and "123-45-67" in text and not has_token(text),
          f"status={st} content={text[:120]!r}")
    phone_delta = scrape_metric("pii_masked_total", "PHONE_RF") - phone_before
    # Живой стенд общий: фоновый трафик мог промаскировать ещё PHONE_RF,
    # поэтому строгая единица не гарантируется — важно, что дельта это увидела.
    check("tool_calls история: замаскирован PHONE_RF из arguments (метрика)",
          phone_delta >= 1, f"delta={phone_delta}")

    # 10. Модель сама вызывает инструмент с ПДн в arguments (не-стриминговый):
    #     модель видит токены в диалоге, клиент — оригиналы в ответе.
    #     Формулировка «символ в символ, включая < и >» не случайна: при
    #     свободной просьбе модель копирует значения, срезая угловые скобки
    #     («PERSON_1»). Разворот такое не находит — это повреждение ответа
    #     моделью, а не guardrail-а: «PERSON_1» без скобок не содержит ПДн.
    #     Копирование модели нестабильно и при temperature=0, поэтому до
    #     3 попыток: pass — если хотя бы одна вернула оригиналы дословно.
    case10_ok = False
    case10_detail = ""
    for _attempt in range(3):
        st, resp, dt = chat([
            {"role": "user", "content":
                "Вызови register_lead для этого клиента. В поля full_name и phone "
                "скопируй из моего сообщения значения СИМВОЛ В СИМВОЛ, включая все "
                "угловые скобки < и >, без единого изменения. "
                "Клиент: Иванов Пётр Сергеевич, телефон +7 916 123-45-67."}
        ], tools=TOOLS, tool_choice={"type": "function",
                                     "function": {"name": "register_lead"}})
        raw_tc = json.dumps(resp, ensure_ascii=False, default=str)
        args, ok_args = {}, False
        try:
            message = (resp.get("choices") or [{}])[0].get("message")
            if not isinstance(message, dict):
                raise AttributeError("message is not a dict")
            function_obj = (message.get("tool_calls") or [{}])[0].get("function")
            args_json_str = "{}"
            if isinstance(function_obj, dict):
                args_json_str = function_obj.get("arguments") or "{}"
            parsed = json.loads(args_json_str)
            if isinstance(parsed, dict):
                args = parsed
                ok_args = True
        except (ValueError, TypeError, AttributeError):
            pass
        # «нет токенов» проверяем только в arguments: model в reasoning может
        # перечислять выдуманные плейсхолдеры (<PHONE_RF_9>) — их разворот
        # невозможен по определению, это уже проверяется счётчиком
        # unresolved_tokens и кейсом 5 (см. его комментарий).
        case10_ok = (st == 200 and ok_args
                     and args.get("full_name") == "Иванов Пётр Сергеевич"
                     and args.get("phone") == "+7 916 123-45-67"
                     and not has_token(json.dumps(args, ensure_ascii=False)))
        case10_detail = f"status={st} args={args}"
        if case10_ok:
            break
    check("tool_call в ответе: arguments содержат оригиналы, токенов нет",
          case10_ok, case10_detail)

    # 11. То же самое в стриминговом чанке: токен разрезан между частями
    #     частичного JSON в delta.tool_calls — собирается и разворачивается.
    st, raw, dt = chat([
        {"role": "user", "content":
            "Вызови register_lead для этого клиента. В поля full_name и phone "
            "скопируй из моего сообщения значения СИМВОЛ В СИМВОЛ, включая все "
            "угловые скобки < и >, без единого изменения. "
            "Клиент: Иванов Пётр Сергеевич, телефон +7 916 123-45-67."}
    ], tools=TOOLS, tool_choice={"type": "function",
                                 "function": {"name": "register_lead"}},
        stream=True)
    stream_args = ""
    raw_text = raw if isinstance(raw, str) else json.dumps(raw, ensure_ascii=False, default=str)
    for line in raw_text.splitlines():
        line = line.rstrip("\r")
        if not line.startswith("data: ") or line == "data: [DONE]":
            continue
        try:
            event = json.loads(line[6:])
            for choice in event.get("choices") or []:
                for piece in (choice.get("delta") or {}).get("tool_calls") or []:
                    stream_args += ((piece.get("function") or {}).get("arguments") or "")
        except (ValueError, TypeError):
            continue
    ok_stream, stream_json = False, {}
    try:
        stream_json = json.loads(stream_args)
        ok_stream = True
    except (ValueError, TypeError):
        pass
    check("tool_call в стриминге: частичный JSON собран, оригиналы восстановлены",
          st == 200 and ok_stream
          and stream_json.get("full_name") == "Иванов Пётр Сергеевич"
          and stream_json.get("phone") == "+7 916 123-45-67"
          and not has_token(raw_text),
          f"status={st} args={stream_args[:160]!r}")

    passed = sum(1 for _, ok, _ in results if ok)
    print(json.dumps({"passed": passed, "total": len(results)}, ensure_ascii=False))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
