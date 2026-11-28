#!/usr/bin/env python3
"""Дымовой тест после развёртывания: живы ли сервисы и работает ли цикл.

Проверяет по порядку:
  1. /health анализатора и анонимизатора;
  2. /analyze на образце с ПДн (найдены ли сущности);
  3. /anonymize напрямую (текст заменился на токены);
  4. вызов модели с обезличиванием — ответ получен и оригиналы восстановлены;
  5. стриминговый запрос принимается;
  6. контрольная модель без обезличивания отвечает.

Запуск (из корня репозитория, стек поднят):
  docker compose cp presidio/tests/smoke.py litellm:/tmp/smoke.py
  docker compose exec litellm python /tmp/smoke.py

Переменные окружения (необязательно):
  GATEWAY_BASE        — по умолчанию http://litellm:4000 (внутри compose-сети)
  OBF_MODEL           — по умолчанию pro-turbo-obf (до 2026-11-28 был chat-pii,
                        старые алиасы владелец стенда удалил из config.yaml)
  PLAIN_MODEL         — по умолчанию pro-turbo (был chat)
  LITELLM_MASTER_KEY  — в контейнере LiteLLM уже задан
Печатает только метаданные; значения ПДн в выводе — из синтетического образца.
"""

import json
import os
import sys
import urllib.error
import urllib.request

ANALYZER = os.environ.get("PRESIDIO_ANALYZER_API_BASE", "http://presidio-analyzer:3000")
ANONYMIZER = os.environ.get("PRESIDIO_ANONYMIZER_API_BASE", "http://presidio-anonymizer:3000")
GATEWAY = os.environ.get("GATEWAY_BASE", "http://litellm:4000")
KEY = os.environ.get("LITELLM_MASTER_KEY") or os.environ.get("LITELLM_VIRTUAL_KEY") or ""

SAMPLE = (
    "Клиент: Иванов Пётр Сергеевич, паспорт 4505 678901, ИНН 7707083893, "
    "СНИЛС 112-233-445 95. Телефон +7 (495) 500-55-50, почта ivanov@example.com, "
    "карта 4111 1111 1111 1111. Живёт в Москве, ул. Тверская, 1. "
    "Повтори этот текст дословно, без комментариев."
)

ENTITIES = [
    "PERSON", "LOCATION", "EMAIL_ADDRESS", "CREDIT_CARD", "IP_ADDRESS",
    "INN_RU", "SNILS", "OGRN", "OGRNIP", "PASSPORT_RF", "PHONE_RF", "BANK_ACCOUNT_RF",
]


def post(url, payload, headers=None, timeout=120):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode(errors="replace")
            try:
                return r.status, json.loads(raw or "{}")
            except json.JSONDecodeError:
                return r.status, {"raw_stream": raw[:600], "stream_chunks": raw.count("data:")}
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")
        return e.code, {"raw": body[:800]}


def get(url, timeout=30):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status, r.read().decode()[:400]
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")[:400]


def step(name, ok, detail=""):
    print(f"[{'OK ' if ok else 'FAIL'}] {name}{(' — ' + detail) if detail else ''}")
    return ok


def main():
    results = []

    st, body = get(f"{ANALYZER}/health")
    results.append(step("analyzer /health", st == 200, f"{st} {body[:60]}"))

    st, body = get(f"{ANONYMIZER}/health")
    results.append(step("anonymizer /health", st == 200, f"{st} {body[:60]}"))

    st, body = post(f"{ANALYZER}/analyze", {
        "text": SAMPLE, "language": "ru", "entities": ENTITIES,
    })
    found = sorted({r.get("entity_type") for r in body}) if isinstance(body, list) else []
    results.append(step("analyzer /analyze", st == 200 and bool(found), f"{st} {found}"))

    st, anon = post(f"{ANONYMIZER}/anonymize", {
        "text": SAMPLE,
        "analyzer_results": body if isinstance(body, list) else [],
        "anonymizers": {e: {"type": "replace", "new_value": f"<{e}>"} for e in found},
    })
    results.append(step("anonymizer /anonymize", st == 200 and "text" in anon,
                        f"{st} {(anon.get('text') or '')[:160]}"))

    auth = {"Authorization": f"Bearer {KEY}"}

    st, resp = post(f"{GATEWAY}/v1/chat/completions", {
        "model": os.environ.get("OBF_MODEL", "pro-turbo-obf"),
        "messages": [{"role": "user", "content": SAMPLE}],
        "max_tokens": 512,
        "temperature": 0,
    }, auth, timeout=300)
    content = ((resp.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
    restored = "Иванов" in content or "7707083893" in content
    results.append(step("PII-модель: ответ получен", st == 200 and bool(content), f"{st}"))
    results.append(step("PII-модель: оригиналы восстановлены", restored, content[:200]))

    st, resp = post(f"{GATEWAY}/v1/chat/completions", {
        "model": os.environ.get("OBF_MODEL", "pro-turbo-obf"),
        "messages": [{"role": "user", "content": SAMPLE}],
        "max_tokens": 512, "temperature": 0, "stream": True,
    }, auth, timeout=300)
    results.append(step("streaming-запрос принят", st in (200,), f"{st} {str(resp)[:120]}"))

    st, resp = post(f"{GATEWAY}/v1/chat/completions", {
        "model": os.environ.get("PLAIN_MODEL", "pro-turbo"),
        "messages": [{"role": "user", "content": "Ответь одним словом: работает?"}],
        "max_tokens": 64, "temperature": 0,
    }, auth, timeout=300)
    results.append(step("контрольная модель не затронута", st == 200, f"{st}"))

    print(json.dumps({"passed": sum(1 for r in results if r), "total": len(results)}))
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
