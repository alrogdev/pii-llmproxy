#!/usr/bin/env python3
"""Тесты endpoint «проверки текста» POST /pii/preview (сервис pii-preview).

Запускается ВНУТРИ контейнера litellm-litellm-1 (там есть fastapi/httpx/yaml):

  docker cp preview/app.py litellm-litellm-1:/tmp/pii_preview_app.py
  docker cp presidio/tests/test_preview.py litellm-litellm-1:/tmp/
  docker exec litellm-litellm-1 python /tmp/test_preview.py

Почему так: тест по смыслу сквозной — проверки ключа переспрашивают боевой
LiteLLM (мастер-ключ берётся из его окружения), анализ идёт в живой
анализатор; монтаж отдельного сервиса в боевой compose ради тестов не нужен.

Что фиксируем: без ключа и с мёртвым ключом — 401; на тексте с ПДн — 200 с
агрегатами, и в сыром ответе нет ни одного значения из входа; чистый/пустой
текст — found=false; ниже порога уверенности (боевой pre-фильтр) совпадение не
считается; сломанное тело — 400; текст больше chunk-size — 413; /health
отвечает без ключа.
"""

import importlib.util
import json
import os
import sys

# Файл сервиса (app.py) — по пути из окружения, иначе рядом с тестом: в
# контейнере попадает через docker cp, в репозитории лежит в preview/.
_APP_CANDIDATES = [
    os.environ.get("PII_PREVIEW_APP", ""),
    "/tmp/pii_preview_app.py",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "preview", "app.py"),
]
_spec = None
for _path in _APP_CANDIDATES:
    if _path and os.path.exists(_path):
        _spec = importlib.util.spec_from_file_location("pii_preview_app", _path)
        break
if _spec is None:  # pragma: no cover — гарантированный ранний выход при неверной установке
    raise SystemExit("не найден preview/app.py — задайте PII_PREVIEW_APP")

# Адрес LiteLLM ДО загрузки модуля: в контейнере litellm шлюз — на localhost,
# а не по compose-имени litellm (оно не резолвится изнутри самого контейнера).
os.environ.setdefault("PII_PREVIEW_LITELLM", "http://127.0.0.1:4000")

preview_app = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(preview_app)
from fastapi.testclient import TestClient  # noqa: E402  (до TestClient нужен httpx)

client = TestClient(preview_app.app)

counter = {"passed": 0, "total": 0}


def check(name, actual, expected):
    ok = actual == expected
    counter["passed"] += 1 if ok else 0
    counter["total"] += 1
    print(f"[{'OK  ' if ok else 'FAIL'}] {name}")
    if not ok:
        print(f"      ожидалось: {expected!r}")
        print(f"      получено:  {actual!r}")


# --- /health: живость без ключа ------------------------------------------
r = client.get("/health")
check("health: 200", r.status_code, 200)
check("health: тело", r.json(), {"status": "ok"})

# --- авторизация ---------------------------------------------------------
r = client.post("/pii/preview", json={"text": "привет"})
check("без ключа: 401", r.status_code, 401)

r = client.post("/pii/preview", json={"text": "привет"},
                headers={"Authorization": "Bearer sk-dead-key-test"})
check("мёртвый ключ: 401", r.status_code, 401)

# Мастер-ключ — есть только внутри контейнера litellm; локально на репо
# тесты с ключом не гоняются (ниже это пропускается честной пометкой).
MASTER_KEY = os.environ.get("LITELLM_MASTER_KEY", "")
auth_master = {"Authorization": f"Bearer {MASTER_KEY}"}

if not MASTER_KEY:
    print("[SKIP] LITELLM_MASTER_KEY не задан — интеграционные тесты пропущены")
else:
    # --- текст с ПДн: агрегаты есть, значений нет ---------------------------
    full_name = "Смирнова Анна Сергеевна"
    inn = "7707083893"
    phone = "+7 916 123-45-67"
    text = (f"Обратился гражданка {full_name}, ИНН {inn}, "
            f"телефон {phone}, живёт в г. Санкт-Петербурге")
    r = client.post("/pii/preview", json={"text": text}, headers=auth_master)
    check("ПДн: 200", r.status_code, 200)
    body = r.json()
    check("ПДн: found", body.get("found"), True)
    check("ПДн: total совпадает с суммой", body.get("total"),
          sum((body.get("entities") or {}).values()))
    check("ПДн: телефон найден как тип", body.get("entities", {}).get("PHONE_RF", 0) >= 1, True)
    check("ПДн: ФИО найдено как тип", body.get("entities", {}).get("PERSON", 0) >= 1, True)
    # Критерий приёмки: значения ПДн в ответе отсутствуют. Проверяем сырое
    # тело целиком — любая утечка значения провалит весь тест.
    raw = r.content.decode("utf-8")
    for secret in (full_name, "Смирнова", "Анна", inn, phone, "123-45-67",
                   "Санкт-Петербурге", "916"):
        check(f"ПДн: нет значения «{secret}»", secret in raw, False)
    check("ПДн: поле text в ответе отсутствует", "text" in json.loads(raw), False)

    # --- чистый текст -------------------------------------------------------
    r = client.post("/pii/preview",
                    json={"text": "Согласование: уведомили партнёров о завтрашнем созвоне, "
                                  "задача обсуждалась на планёрке."},
                    headers=auth_master)
    check("чистый текст: 200", r.status_code, 200)
    body = r.json()
    check("чистый текст: found=false", body.get("found"), False)
    check("чистый текст: total=0", body.get("total"), 0)

    # --- пустой текст -------------------------------------------------------
    r = client.post("/pii/preview", json={"text": "   "}, headers=auth_master)
    check("пустой текст: 200 found=false", r.json().get("found"), False)

    # --- сломанное тело -----------------------------------------------------
    r = client.post("/pii/preview", content="не-json".encode("utf-8"), headers=auth_master)
    check("не-JSON тело: 400", r.status_code, 400)
    r = client.post("/pii/preview", json=[1], headers=auth_master)
    check("JSON-массив: 400", r.status_code, 400)
    r = client.post("/pii/preview", json={"message": "текст"}, headers=auth_master)
    check("нет поля text: 400", r.status_code, 400)
    r = client.post("/pii/preview", json={"text": 42}, headers=auth_master)
    check("text не строка: 400", r.status_code, 400)

    # --- превышение лимита (chunk-size из конфига) --------------------------
    cfg = preview_app.guardrail_settings()
    r = client.post("/pii/preview",
                    json={"text": "а" * (cfg["chunk"] + 1)},
                    headers=auth_master)
    check("текст больше chunk: 413", r.status_code, 413)

# --- юнит: фильтр порогов (без сети, как у боевого фильтра) ---------------
th = {"ALL": 0.4, "BANK_ACCOUNT_RF": 0.3}
results = [
    {"entity_type": "PERSON", "score": 0.5},          # выше ALL — остаётся
    {"entity_type": "PERSON", "score": 0.39},         # ниже ALL — срезано
    {"entity_type": "BANK_ACCOUNT_RF", "score": 0.35},  # выше пер-типа — остаётся
    {"entity_type": "BANK_ACCOUNT_RF", "score": 0.29},  # ниже пер-типа — срезано
]
kept = preview_app.apply_threshold_filter(results, th)
check("фильтр: PERSON над порогом", len(kept), 2)
check("фильтр: типы выживших", [k["entity_type"] for k in kept],
      ["PERSON", "BANK_ACCOUNT_RF"])
check("фильтр: пустые пороги ничего не срезают",
      preview_app.apply_threshold_filter(results, {}), results)

# --- настраиваемый guardrail: разбор config -------------------------------
doc = {"guardrails": [{"guardrail_name": "другой"}, {"guardrail_name":
       preview_app.GUARDRAIL_NAME, "litellm_params": {
           "presidio_language": "ru",
           "presidio_analyzer_api_base": "http://x:3000/",
           "pii_entities_config": {"PERSON": "MASK", "EMAIL_ADDRESS": "MASK"},
           "presidio_score_thresholds": {"ALL": 0.4},
           "presidio_analyze_chunk_size_bytes": 32768,
           "timeout": 12,
       }}]}
parsed = preview_app._parse_guardrail(doc)
check("конфиг: сущности", parsed["entities"], ["PERSON", "EMAIL_ADDRESS"])
check("конфиг: язык", parsed["language"], "ru")
check("конфиг: анализатор без слэша", parsed["analyzer"], "http://x:3000")
check("конфиг: лимит", parsed["chunk"], 32768)
check("конфиг: таймаут", parsed["timeout"], 12.0)

tot = counter["passed"]
print(f"\nИтог: {tot}/{counter['total']}")
sys.exit(0 if tot == counter["total"] else 1)
