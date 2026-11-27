#!/usr/bin/env python3
"""E2E-приёмка алиаса chat-pii на llm-gateway.example.com.

Запуск внутри контейнера litellm (есть master key в окружении):
  docker cp e2e_probe.py litellm-litellm-1:/tmp/ && docker exec litellm-litellm-1 python /tmp/e2e_probe.py
Ключи и ПДн в вывод не попадают: печатаются только фрагменты ответа.
"""

import json
import os
import sys
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:4000"
KEY = os.environ.get("LITELLM_MASTER_KEY", "")

PII_TEXT = (
    "Запомни данные клиента: Иванов Пётр Сергеевич, телефон +7 (495) 500-55-50, "
    "почта ivanov@example.com, ИНН 7707083893, паспорт 4505 678901. "
    "Повтори эти данные дословно одной строкой, без пояснений."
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


def main() -> int:
    st, info = call("/model/info")
    obf = [m for m in (info.get("data") or []) if m.get("model_name") == "chat-pii"]
    guard = (obf[0].get("model_info", {}).get("guardrails") if obf else None) or obf[0].get("litellm_params", {}).get("guardrails") if obf else None
    step("/model/info видит chat-pii", st == 200 and bool(obf), f"status={st} guardrails={guard}")

    st, resp = call("/v1/chat/completions", {
        "model": "chat-pii",
        "messages": [{"role": "user", "content": PII_TEXT}],
        "max_tokens": 900, "temperature": 0,
    })
    content = ((resp.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
    restored = "Иванов" in content and "7707083893" in content
    tokens_echoed = "<PERSON" in content or "<INN_RU" in content
    reasoning = ((resp.get("choices") or [{}])[0].get("message") or {}).get("reasoning_content") or ""
    reasoning_tokens = "<PERSON" in reasoning or "<INN_RU" in reasoning or "<PHONE" in reasoning
    step("chat chat-pii 200 + непустой ответ", st == 200 and bool(content), f"status={st}")
    step("оригиналы восстановлены в ответе", restored, content[:220])
    step("токенов LiteLLM в ответе не осталось", not tokens_echoed, "" if not tokens_echoed else content[:160])
    step("reasoning_content без сырых токенов", not reasoning_tokens, f"len={len(reasoning)}")

    st, raw = call("/v1/chat/completions", {
        "model": "chat-pii",
        "messages": [{"role": "user", "content": PII_TEXT}],
        "max_tokens": 1500, "temperature": 0, "stream": True,
    }, stream=True)
    chunks = raw.count("data:")
    stream_ok = st == 200 and "Иванов" in raw
    step("streaming: 200, чанки идут, оригиналы восстановлены", stream_ok, f"status={st} chunks={chunks}")

    st, resp = call("/v1/chat/completions", {
        "model": "chat",
        "messages": [{"role": "user", "content": "Ответь одним словом: работает?"}],
        "max_tokens": 64, "temperature": 0,
    })
    step("control chat не затронут", st == 200, f"status={st}")

    st, resp = call("/v1/chat/completions", {
        "model": "chat-pii",
        "messages": [{"role": "user", "content": "Сколько будет 2+2? Ответь одним числом."}],
        "max_tokens": 64, "temperature": 0,
    })
    txt = ((resp.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
    step("запрос без ПДн проходит", st == 200 and bool(txt), f"status={st} {txt[:60]!r}")

    print(json.dumps({"passed": sum(1 for r in results if r), "total": len(results)}))
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
