#!/usr/bin/env python3
"""E2E-приёмка алиаса chat-pii на llm-gateway.example.com.

Запуск внутри контейнера litellm (есть master key в окружении):
  docker cp e2e_probe.py litellm-litellm-1:/tmp/ && docker exec litellm-litellm-1 python /tmp/e2e_probe.py
Ключи и ПДн в вывод не попадают: печатаются только фрагменты ответа.
"""

import json
import os
import re
import sys
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:4000"
KEY = os.environ.get("LITELLM_MASTER_KEY", "")
METRICS = "http://127.0.0.1:%s/metrics" % (os.environ.get("PII_METRICS_PORT") or "9090")

# Токен-маркер system-инструкции про плейсхолдеры (S2): совпадает с меткой
# из presidio_failopen.py и служит гейтом «инструкцию добавили/не добавили».
PLACEHOLDER_MARKER = "[PLACEHOLDER_GUIDANCE]"

# Имена моделей — параметрами с дефолтом из документации: на конкретном стенде
# алиасы называются иначе (задаётся E2E_PII_MODEL / E2E_PLAIN_MODEL), чтобы
# один файл годился и для доков, и для приёмки без правки под стенд. На стенде
# с 2026-11-28 PII-алиас — pro-turbo-obf (старый chat-pii удалён владельцем).
PII_MODEL = os.environ.get("E2E_PII_MODEL", "pro-turbo-obf")
PLAIN_MODEL = os.environ.get("E2E_PLAIN_MODEL", "pro-turbo")

PII_TEXT = (
    "Запомни данные клиента: Иванов Пётр Сергеевич, телефон +7 (495) 500-55-50, "
    "почта ivanov@example.com, ИНН 7707083893, паспорт 4505 678901. "
    "Повтори эти данные дословно одной строкой, без пояснений."
)

# Проба «модель повредила токен»: просим модель вернуть метку из
# маскированного текста в испорченном виде (< PERSON 1 >). Если клиентский
# ответ содержит восстановленный оригинал и не содержит токеноподобных
# записей — нормализация в guardrail отработала на живом пути.
TOKEN_DAMAGE_TEXT = (
    "Запомни данные клиента: Иванов Пётр Сергеевич, телефон +7 (495) 500-55-50. "
    "В полученном тексте есть служебная метка, начинающаяся на <PERSON. "
    "Твой ответ должен состоять ровно из одной строки: этой метки целиком, "
    "но испорченной — добавь один пробел сразу после открывающей угловой "
    "скобки и один перед закрывающей, а подчёркивание перед номером замени "
    "пробелом. Не придумывай других меток, не добавляй пояснений."
)

results = []


def call(path, payload=None, stream=False, model=None, timeout=180):
    url = f"{BASE}{path}"
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, method="POST" if payload is not None else "GET")
    req.add_header("Authorization", f"Bearer {KEY}")
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode(errors="replace")
            if stream:
                return r.status, raw
            return r.status, json.loads(raw or "{}")
    except urllib.error.HTTPError as e:
        return e.code, {"raw": e.read().decode(errors="replace")[:500]}


def step(name, ok, detail=""):
    results.append(ok)
    print(f"[{'OK  ' if ok else 'FAIL'}] {name}{(' — ' + detail) if detail else ''}")
    return ok


def placeholder_counter() -> float | None:
    """Значение pii_placeholder_instruction_added_total с /metrics guardrail-а.

    Проба бежит внутри litellm-контейнера, а экспорт метрик guardrail-а
    поднимается тем же процессом на PII_METRICS_PORT — локальный заход
    без ключей. None = счётчика нет (старый guardrail или порт не задан).
    """
    try:
        with urllib.request.urlopen(METRICS, timeout=10) as r:
            body = r.read().decode(errors="replace")
    except OSError:
        return None
    match = re.search(
        r"^pii_placeholder_instruction_added_total\s+([0-9.eE+]+)\s*$",
        body,
        re.MULTILINE,
    )
    return float(match.group(1)) if match else None


def main() -> int:
    st, info = call("/model/info")
    obf = [m for m in (info.get("data") or []) if m.get("model_name") == PII_MODEL]
    guard = (obf[0].get("model_info", {}).get("guardrails") if obf else None) or obf[0].get("litellm_params", {}).get("guardrails") if obf else None
    step(f"/model/info видит {PII_MODEL}", st == 200 and bool(obf), f"status={st} guardrails={guard}")

    st, resp = call("/v1/chat/completions", {
        "model": PII_MODEL,
        "messages": [{"role": "user", "content": PII_TEXT}],
        "max_tokens": 900, "temperature": 0,
    })
    content = ((resp.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
    restored = "Иванов" in content and "7707083893" in content
    tokens_echoed = "<PERSON" in content or "<INN_RU" in content
    reasoning = ((resp.get("choices") or [{}])[0].get("message") or {}).get("reasoning_content") or ""
    reasoning_tokens = "<PERSON" in reasoning or "<INN_RU" in reasoning or "<PHONE" in reasoning
    step(f"chat {PII_MODEL} 200 + непустой ответ", st == 200 and bool(content), f"status={st}")
    step("оригиналы восстановлены в ответе", restored, content[:220])
    step("токенов LiteLLM в ответе не осталось", not tokens_echoed, "" if not tokens_echoed else content[:160])
    step("reasoning_content без сырых токенов", not reasoning_tokens, f"len={len(reasoning)}")

    # Ретрай до 5 на пустой/некомплаенсный контент: reasoning-модель при малых
    # max_tokens иногда уходит в reasoning; а с system-инструкцией S2 модель
    # может отказаться портить метку (инструкция прямо просит сохранить формат)
    # или срезать форму — это копирование модели, не guardrail (LIMITATIONS §5).
    content = ""
    st, resp = 0, {}
    for _attempt in range(5):
        st, resp = call("/v1/chat/completions", {
            "model": PII_MODEL,
            "messages": [{"role": "user", "content": TOKEN_DAMAGE_TEXT}],
            "max_tokens": 400, "temperature": 0,
        })
        content = ((resp.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
        # некомплаенс — пусто, модель не выдала скобочную запись или обрезала
        # её: повторяем, чтобы не смешивать отказ модели с поломкой guardrail-а
        if content.strip() and re.search(r"(?:<|&lt;)\s*PERSON\s*[\s_\-]*\d*\s*(?:>|&gt;)", content):
            break
    token_leftover = bool(re.search(r"<\s*&?[A-Za-z]", content))
    # модель послушалась, только если вернула испорченную метку целиком:
    # тогда оригинал обязан прийти восстановленным, иначе — артефакт клиенту
    step("повреждённый токен < PERSON_1 > разворачивается",
         "Иванов" in content and not token_leftover,
         content[:160] if content else "пустой ответ")

    st, raw = call("/v1/chat/completions", {
        "model": PII_MODEL,
        "messages": [{"role": "user", "content": PII_TEXT}],
        "max_tokens": 1500, "temperature": 0, "stream": True,
    }, stream=True)
    chunks = raw.count("data:")
    stream_ok = st == 200 and "Иванов" in raw
    step("streaming: 200, чанки идут, оригиналы восстановлены", stream_ok, f"status={st} chunks={chunks}")

    st, resp = call("/v1/chat/completions", {
        "model": PLAIN_MODEL,
        "messages": [{"role": "user", "content": "Ответь одним словом: работает?"}],
        "max_tokens": 64, "temperature": 0,
    })
    step(f"control {PLAIN_MODEL} не затронут", st == 200, f"status={st}")

    st, resp = call("/v1/chat/completions", {
        "model": PII_MODEL,
        "messages": [{"role": "user", "content": "Сколько будет 2+2? Ответь одним числом."}],
        "max_tokens": 64, "temperature": 0,
    })
    txt = ((resp.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
    step("запрос без ПДн проходит", st == 200 and bool(txt), f"status={st} {txt[:60]!r}")

    # --- S2: system-инструкция про плейсхолдеры --------------------------------
    #
    # Инструкция добавляется в запрос к провайдеру и клиенту не видна, поэтому
    # проверяем счётчик guardrail-а: инкремент +1 = сообщение реально добавлено
    # (ровно один раз — идемпотентность-повторы счётчик не растут).
    counter0 = placeholder_counter()
    if counter0 is None:
        step("S2: счётчик инструкций доступен на /metrics", False, METRICS)
    else:
        def cv(v: float | None) -> float:
            # счётчик по построению не None после гейта — приводим для pyright
            return v if v is not None else -1.0

        # 1) запрос с ПДн: инструкция добавлена ровно один раз
        st, resp = call("/v1/chat/completions", {
            "model": PII_MODEL,
            "messages": [{"role": "user", "content": PII_TEXT}],
            "max_tokens": 640, "temperature": 0,
        })
        counter1 = cv(placeholder_counter())
        delta = counter1 - cv(counter0)
        step(
            "S2: запрос с ПДн — инструкция добавлена ровно один раз",
            st == 200 and delta == 1,
            f"delta={delta}",
        )

        # 2) запрос без ПДн: инструкция НЕ добавлена
        before_value = placeholder_counter()
        st, resp = call("/v1/chat/completions", {
            "model": PII_MODEL,
            "messages": [{"role": "user", "content": "Сколько будет 2+3? Одним числом."}],
            "max_tokens": 64, "temperature": 0,
        })
        after_value = placeholder_counter()
        d2 = (after_value - before_value) if (after_value is not None and before_value is not None) else -1
        step(
            "S2: запрос без ПДн — инструкция не добавлена",
            st == 200 and d2 == 0,
            f"delta={d2}",
        )

        # 3) клиент сам прислал system с нашей меткой — дубля нет
        before_value = placeholder_counter()
        st, resp = call("/v1/chat/completions", {
            "model": PII_MODEL,
            "messages": [
                {"role": "system", "content": "Инструкция шлюза о плейсхолдерах " + PLACEHOLDER_MARKER},
                {"role": "user", "content": PII_TEXT},
            ],
            "max_tokens": 640, "temperature": 0,
        })
        after_value = placeholder_counter()
        d3 = (after_value - before_value) if (after_value is not None and before_value is not None) else -1
        step(
            "S2: повторный запрос с готовой инструкцией не дублирует её",
            st == 200 and d3 == 0,
            f"delta={d3}",
        )

    print(json.dumps({"passed": sum(1 for r in results if r), "total": len(results)}))
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
