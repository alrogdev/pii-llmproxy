#!/usr/bin/env python3
"""Приёмка dry_run (detect/теневого) режима guardrail-а — внутри контейнера litellm.

Запуск:
  docker cp test_detect.py litellm-litellm-1:/tmp/ \
    && docker exec litellm-litellm-1 python /tmp/test_detect.py

Живого провайдера и маскировки не требует: текст прогоняется через реальный
presidio-analyzer (сервис compose), доказательства — в фактах запроса и метриках:

  * при dry_run текст (messages / inputs["texts"]) НЕ меняется, в metadata
    не появляется pii_tokens — провайдеру уходит исходный текст;
  * pii_detect_total{entity} и pii_requests_total{result=detect*} растут;
  * pii_masked_total и pii_fail_open_total на тех же прогонах расти НЕ должны.

«Маскировали бы» сверяется с фактической маскировкой контрольного недетект-
инстанса того же класса: механика detect проверяется против живой маскировки.
"""

import asyncio
import json
import os
import sys
from pathlib import Path

# Экспорт по HTTP в тесте ни к чему: гасим порт ДО импорта модуля (аналог test_metrics).
os.environ["PII_METRICS_PORT"] = "0"

_FOR_CANDIDATES = [
    Path(__file__).resolve().parent.parent.parent / "litellm" / "guardrails",
    Path("/app/guardrails"),
]
for _guardrails in _FOR_CANDIDATES:
    if (_guardrails / "presidio_failopen.py").exists():
        # Родитель нужен для импорта пакета guardrails.* (как в живом litellm),
        # сама папка — для прямого импорта presidio_metrics в юнит-части.
        sys.path.insert(0, str(_guardrails.parent))
        sys.path.insert(0, str(_guardrails))
        break

from guardrails.presidio_failopen import FailOpenPresidioPII  # noqa: E402
from guardrails import presidio_metrics as m  # noqa: E402

ANALYZER = os.environ.get("DETECT_ANALYZER_BASE", "http://presidio-analyzer:3000")
ANONYMIZER = os.environ.get("DETECT_ANONYMIZER_BASE", "http://presidio-anonymizer:3000")
DEAD_ANALYZER = os.environ.get("DETECT_DEAD_BASE", "http://127.0.0.1:9")

MASK_CONFIG = {"PERSON": "MASK", "PHONE_RF": "MASK", "INN_RU": "MASK", "EMAIL_ADDRESS": "MASK"}
BLOCK_CONFIG = dict(MASK_CONFIG, PASSPORT_RF="BLOCK")

PII_TEXT = (
    "Позвоните Ивану Петрову по номеру +7 (916) 500-55-50 или напишите "
    "на ivanov@example.com, ИНН 7707083893."
)
CLEAN_TEXT = "Сколько будет 2+2? Ответь одним числом."

results = []


def check(name, ok, detail: object = ""):
    if not isinstance(detail, str):
        detail = str(detail)
    results.append(bool(ok))
    print(f"[{'OK  ' if ok else 'FAIL'}] {name}{(' — ' + detail) if detail else ''}")
    return bool(ok)


def delta(name_metric, labels=None, since=0.0):
    return sample(name_metric, labels or {}) - since


def sample(name, labels=None):
    value = m.get_sample(name, labels or {})
    return 0.0 if value is None else float(value)


def make_guardrail(dry_run, analyzer=ANALYZER, config=MASK_CONFIG, fail_open=True):
    return FailOpenPresidioPII(
        guardrail_name="detect-test",
        mode="pre_call",
        dry_run=dry_run,
        fail_open=fail_open,
        timeout=5,
        presidio_language="ru",
        presidio_analyzer_api_base=analyzer,
        presidio_anonymizer_api_base=ANONYMIZER,
        output_parse_pii=True,
        pii_entities_config=config,
    )


def request(messages):
    return {"model": "detect-test-model", "messages": messages, "metadata": {}}


# --- юнит: счётчик detect и сводка --------------------------------------------
base = sample("pii_detect_total", {"entity": "PERSON"})
m.record_detect("Иванов и снова <PERSON_1>", {"<PERSON_1>": "Иванов"})
check("detect: вхождения по тексту считаются",
      delta("pii_detect_total", {"entity": "PERSON"}, base) == 1.0)

base = sample("pii_detect_total", {"entity": "PERSON"})
m.record_detect(None, {"<PERSON 1>": "мусор"})
check("detect: неканонический токен не растит метрику",
      delta("pii_detect_total", {"entity": "PERSON"}, base) == 0.0)

summary = m.summarize_entities({"<PERSON_1>": "Иванов", "<PERSON_2>": "Петров", "<ZZ_9>": "?"})
check("detect: сводка по типам без ПДн (канонический вид = лейбл)",
      summary == {"PERSON": 2, "ZZ": 1}, summary)

check("экспозиция показывает pii_detect_total",
      "pii_detect_total" in m.render_metrics())


# --- живой анализатор ----------------------------------------------------------
async def main() -> int:
    g = make_guardrail(dry_run=True)
    b_pers = sample("pii_detect_total", {"entity": "PERSON"})
    b_req = sample("pii_requests_total", {"result": "detect"})
    b_masked = sample("pii_requests_total", {"result": "masked"})
    b_masked_ent = sample("pii_masked_total", {"entity": "PERSON"})
    b_fo = sample("pii_fail_open_total")

    data = request([{"role": "user", "content": PII_TEXT}])
    out = await g.async_pre_call_hook(user_api_key_dict=None, cache=None,
                                      data=data, call_type="completion")
    content = (out.get("messages") or [{}])[0].get("content")
    check("dry-run pre-call: данные возвращены вызывающему", out is data)
    check("dry-run pre-call: текст НЕ замаскирован", content == PII_TEXT, repr(content)[:120])
    tokens_left = (out.get("metadata") or {}).get("pii_tokens")
    check("dry-run pre-call: metadata БЕЗ pii_tokens", not tokens_left,
          json.dumps(out.get("metadata") or {})[:160])
    check("dry-run pre-call: pii_detect_total{PERSON} вырос",
          delta("pii_detect_total", {"entity": "PERSON"}, b_pers) >= 1.0,
          delta("pii_detect_total", {"entity": "PERSON"}, b_pers))
    check("dry-run pre-call: результат запроса = detect",
          delta("pii_requests_total", {"result": "detect"}, b_req) == 1.0)
    check("dry-run pre-call: masked-счётчики НЕ тронуты",
          (delta("pii_requests_total", {"result": "masked"}, b_masked),
           delta("pii_masked_total", {"entity": "PERSON"}, b_masked_ent)) == (0.0, 0.0))
    check("dry-run pre-call: fail-open НЕ растёт",
          delta("pii_fail_open_total", since=b_fo) == 0.0)

    # запрос без ПДн: detect считается, лейблы сущностей не появляются
    b_pers = sample("pii_detect_total", {"entity": "PERSON"})
    b_req = sample("pii_requests_total", {"result": "detect"})
    out = await g.async_pre_call_hook(user_api_key_dict=None, cache=None,
                                      data=request([{"role": "user", "content": CLEAN_TEXT}]),
                                      call_type="completion")
    check("dry-run: запрос без ПДн — текст как был",
          (out.get("messages") or [{}])[0].get("content") == CLEAN_TEXT)
    check("dry-run: без ПДн результат detect тоже считается",
          delta("pii_requests_total", {"result": "detect"}, b_req) == 1.0)
    check("dry-run: без ПДн лейблы сущностей не растут",
          delta("pii_detect_total", {"entity": "PERSON"}, b_pers) == 0.0)

    # контроль той же механики без dry_run: маскировка обязана работать
    g_real = make_guardrail(dry_run=False)
    b_masked_ent = sample("pii_masked_total", {"entity": "PERSON"})
    b_masked_req = sample("pii_requests_total", {"result": "masked"})
    out = await g_real.async_pre_call_hook(user_api_key_dict=None, cache=None,
                                           data=request([{"role": "user", "content": PII_TEXT}]),
                                           call_type="completion")
    real_content = (out.get("messages") or [{}])[0].get("content") or ""
    real_masked = delta("pii_masked_total", {"entity": "PERSON"}, b_masked_ent)
    check("контроль без dry_run: текст маскируется",
          "Иванов" not in real_content, repr(real_content)[:120])
    check("контроль без dry_run: masked{PERSON} вырос", real_masked >= 1.0, real_masked)
    check("контроль без dry_run: результат запроса = masked",
          delta("pii_requests_total", {"result": "masked"}, b_masked_req) >= 1.0)

    # BLOCK-сущность при dry_run: НЕ отклонять, считать detect_blocked
    g_block = make_guardrail(dry_run=True, config=BLOCK_CONFIG)
    b_bl = sample("pii_requests_total", {"result": "detect_blocked"})
    block_text = "Паспорт 4505 123456, серия и номер."
    data = request([{"role": "user", "content": block_text}])
    out = await g_block.async_pre_call_hook(user_api_key_dict=None, cache=None,
                                            data=data, call_type="completion")
    content = (out.get("messages") or [{}])[0].get("content")
    check("dry-run BLOCK: запрос не отклонён, текст не изменён",
          content == block_text, repr(content)[:80])
    check("dry-run BLOCK: результат detect_blocked",
          delta("pii_requests_total", {"result": "detect_blocked"}, b_bl) == 1.0)

    # недоступный анализатор + fail_open=true: текст уходит, алерт-счётчик молчит
    g_dead = make_guardrail(dry_run=True, analyzer=DEAD_ANALYZER)
    b_fo = sample("pii_fail_open_total")
    b_dfo = sample("pii_requests_total", {"result": "detect_fail_open"})
    data = request([{"role": "user", "content": PII_TEXT}])
    out = await g_dead.async_pre_call_hook(user_api_key_dict=None, cache=None,
                                           data=data, call_type="completion")
    content = (out.get("messages") or [{}])[0].get("content")
    check("dry-run fail-open: запрос уходит без изменений", content == PII_TEXT, repr(content)[:80])
    check("dry-run fail-open: результат detect_fail_open",
          delta("pii_requests_total", {"result": "detect_fail_open"}, b_dfo) == 1.0)
    check("dry-run fail-open: pii_fail_open_total НЕ растёт (алерт не шумит)",
          delta("pii_fail_open_total", since=b_fo) == 0.0)

    # недоступный анализатор + fail_open=false: исключение пробрасывается
    g_strict = make_guardrail(dry_run=True, analyzer=DEAD_ANALYZER, fail_open=False)
    b_dfo = sample("pii_requests_total", {"result": "detect_fail_open"})
    raised = None
    try:
        await g_strict.async_pre_call_hook(user_api_key_dict=None, cache=None,
                                           data=request([{"role": "user", "content": PII_TEXT}]),
                                           call_type="completion")
    except Exception as e:  # noqa: BLE001 - проверяем именно проброс
        raised = e
    check("dry-run fail-closed: анализ не удался — ошибка клиенту", raised is not None,
          type(raised).__name__ if raised else "исключения не было")
    check("dry-run fail-closed: нет счёта detect_fail_open",
          delta("pii_requests_total", {"result": "detect_fail_open"}, b_dfo) == 0.0)

    # unified-путь apply_guardrail: тексты не тронуты, счёт по masked-тексту
    b_pers = sample("pii_detect_total", {"entity": "PERSON"})
    b_req = sample("pii_requests_total", {"result": "detect"})
    inputs = {"texts": [PII_TEXT]}
    request_data = {"metadata": {}}
    await g.apply_guardrail(inputs=inputs, request_data=request_data, input_type="request")
    check("dry-run apply_guardrail: texts НЕ замаскированы",
          inputs["texts"] == [PII_TEXT], repr(inputs["texts"])[:120])
    check("dry-run apply_guardrail: metadata БЕЗ pii_tokens",
          not ((request_data.get("metadata") or {}).get("pii_tokens")))
    check("dry-run apply_guardrail: лейбл PERSON вырос",
          delta("pii_detect_total", {"entity": "PERSON"}, b_pers) >= 1.0,
          delta("pii_detect_total", {"entity": "PERSON"}, b_pers))
    check("dry-run apply_guardrail: результат = detect",
          delta("pii_requests_total", {"result": "detect"}, b_req) >= 1.0)

    # ветка ответа в теневом запросе: нет токенов — исходы запроса не считаются
    b_req = sample("pii_requests_total", {"result": "detect"})
    await g.apply_guardrail(inputs={"texts": [real_content]},
                            request_data={"metadata": {}}, input_type="response")
    check("dry-run: ветка ответа не инкрементирует исходы запроса",
          delta("pii_requests_total", {"result": "detect"}, b_req) == 0.0)

    print(json.dumps({"passed": sum(1 for r in results if r), "total": len(results)}))
    return 0 if all(results) else 1


if __name__ == "__main__":
    # Юнит-часть уже отработала на импорте; асинхронная — здесь.
    code = 0 if all(results) else 1
    live = asyncio.run(main())
    sys.exit(code or live)
