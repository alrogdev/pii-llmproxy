#!/usr/bin/env python3
"""Маскировка и разворот аргументов tool_calls (задача B2).

Запуск внутри контейнера litellm:
  docker cp test_tool_calls.py litellm-litellm-1:/tmp/ && docker exec litellm-litellm-1 python /tmp/test_tool_calls.py

Два слоя:
  юнит-часть (без анализатора) — обход держателей arguments, разворот,
  распределение токенов;
  живая часть (анализатор + анонимайзер) — маскировка запроса, dry_run,
  fail-open, BLOCK, разворот ответа, стриминг с частичным JSON.
Модель не вызывается: бесплатно.
"""

import asyncio
import copy
import json
import os
import sys
from pathlib import Path

# Экспорт по HTTP в тесте ни к чему: гасим порт ДО импорта модуля (аналог test_detect).
os.environ["PII_METRICS_PORT"] = "0"

_FOR_CANDIDATES = [
    Path(__file__).resolve().parent.parent.parent / "litellm" / "guardrails",
    Path("/app/guardrails"),
]
for _guardrails in _FOR_CANDIDATES:
    if (_guardrails / "presidio_failopen.py").exists():
        sys.path.insert(0, str(_guardrails.parent))
        sys.path.insert(0, str(_guardrails))
        break

from guardrails.presidio_failopen import FailOpenPresidioPII  # noqa: E402
from guardrails import presidio_metrics as m  # noqa: E402

ANALYZER = os.environ.get("DETECT_ANALYZER_BASE", "http://presidio-analyzer:3000")
ANONYMIZER = os.environ.get("DETECT_ANONYMIZER_BASE", "http://presidio-anonymizer:3000")
DEAD_ANALYZER = os.environ.get("DETECT_DEAD_BASE", "http://127.0.0.1:9")

MASK_CONFIG = {"PERSON": "MASK", "PHONE_RF": "MASK"}
BLOCK_CONFIG = {"PERSON": "MASK", "PHONE_RF": "MASK", "PASSPORT_RF": "BLOCK"}

PII_ARGS = '{"full_name": "Иванов Пётр Сергеевич", "phone": "+7 916 123-45-67"}'
CLEAN_ARGS = '{"city": "Москва", "amount": 42}'

results = []


def check(name, ok, detail: object = ""):
    if not isinstance(detail, str):
        detail = str(detail)
    results.append(bool(ok))
    print(f"[{'OK  ' if ok else 'FAIL'}] {name}{(' — ' + detail) if detail else ''}")
    return bool(ok)


def sample(name, labels=None):
    value = m.get_sample(name, labels or {})
    return 0.0 if value is None else float(value)


def delta(name_metric, labels=None, since=0.0):
    return sample(name_metric, labels or {}) - since


def make_guardrail(dry_run=False, analyzer=ANALYZER, config=MASK_CONFIG, fail_open=True):
    return FailOpenPresidioPII(
        guardrail_name="tool-calls-test",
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


def tool_history():
    """История с tool_call, у которого ПДн только в arguments."""
    return [
        {"role": "user", "content": "Оформи обращение."},
        {"role": "assistant", "content": None, "tool_calls": [
            {"id": "call_b2", "type": "function", "function": {
                "name": "register_lead", "arguments": PII_ARGS}},
        ]},
        {"role": "tool", "role_tool_call_id": "call_b2", "content": "ОК"},
        {"role": "user", "content": "Готово? Ответь одним словом."},
    ]


def request(messages):
    return {"model": "tool-calls-test-model", "messages": messages, "metadata": {}}


# --- юнит: держатели arguments -------------------------------------------------
from guardrails.presidio_failopen import _argument_holders  # noqa: E402

holders = _argument_holders([
    {"role": "user", "content": "текст"},
    {"role": "assistant", "tool_calls": [
        {"id": "c1", "type": "function", "function": {"name": "a", "arguments": "{ARGS1}"}},
        {"id": "c2", "type": "function", "function": {"name": "b", "arguments": 5}},
    ]},
    {"role": "assistant", "function_call": {"name": "legacy", "arguments": "{ARGS2}"}},
    {"role": "tool", "content": "результат"},
])
check("обход: arguments-строки в tool_calls и legacy function_call найдены",
      [h["arguments"] for h in holders] == ["{ARGS1}", "{ARGS2}"], holders)

check("обход: пустая история → пусто", _argument_holders([]) == [])
check("обход: не-словари не роняют обход",
      _argument_holders(["мусор", {"tool_calls": "мусор"}]) == [])

# --- разворот arguments (без анализатора) --------------------------------------
_tokens = {"<PERSON_1>": "Иванов Пётр", "<PHONE_RF_1>": "+7 916 123-45-67"}
_inputs = {"texts": [], "tool_calls": [
    {"id": "c1", "type": "function", "function": {
        "name": "register_lead",
        "arguments": '{"name": "<PERSON_1>", "phone": "<PERSON_1>", "tel": "<PHONE_RF_1>"}'}},
    # повреждённая моделью форма — чинится нормализацией
    {"id": "c2", "type": "function", "function": {
        "name": "note", "arguments": '{"who": "< PERSON_1 >"}'}},
]}
FailOpenPresidioPII._unmask_tool_call_arguments(_inputs, _tokens)
first = json.loads(_inputs["tool_calls"][0]["function"]["arguments"])
check("разворот: оригиналы в arguments, одно значение — один токен",
      first["name"] == "Иванов Пётр" and first["phone"] == "Иванов Пётр"
      and first["tel"] == "+7 916 123-45-67", first)
second = json.loads(_inputs["tool_calls"][1]["function"]["arguments"])
check("разворот: повреждённая форма < PERSON_1 > чинится", second["who"] == "Иванов Пётр", second)
empty_inputs = {"tool_calls": [{"function": {"arguments": '{"x": 1}'}}]}
FailOpenPresidioPII._unmask_tool_call_arguments(empty_inputs, {})
check("разворот: без токенов ничего не меняется",
      empty_inputs["tool_calls"][0]["function"]["arguments"] == '{"x": 1}')


# --- живой анализатор ----------------------------------------------------------
async def main() -> int:
    # 1. pre_call: ПДн в arguments истории маскируются, content не трогается
    g = make_guardrail()
    b_pers = sample("pii_masked_total", {"entity": "PERSON"})
    b_phone = sample("pii_masked_total", {"entity": "PHONE_RF"})
    b_req = sample("pii_requests_total", {"result": "masked"})
    data = request(tool_history())
    out = await g.async_pre_call_hook(user_api_key_dict=None, cache=None,
                                      data=data, call_type="completion")
    masked_args = out["messages"][1]["tool_calls"][0]["function"]["arguments"]
    check("pre_call: tool_call замаскирован (нет ФИО и телефона)",
          "Иванов" not in masked_args and "123-45-67" not in masked_args, masked_args)
    check("pre_call: в arguments появились токены <PERSON_N> и <PHONE_RF_N>",
          "<PERSON_" in masked_args and "<PHONE_RF_" in masked_args, masked_args)
    check("pre_call: последний user-текст не тронут",
          out["messages"][3]["content"] == "Готово? Ответь одним словом.")
    tokens = (out.get("metadata") or {}).get("pii_tokens") or {}
    check("pre_call: токены записаны в metadata.pii_tokens",
          len(tokens) == 2 and "Иванов" in str(list(tokens.values())), tokens)
    check("pre_call: masked-счётчики растут (PERSON и PHONE_RF)",
          delta("pii_masked_total", {"entity": "PERSON"}, b_pers) >= 1.0
          and delta("pii_masked_total", {"entity": "PHONE_RF"}, b_phone) >= 1.0)
    check("pre_call: исход masked засчитан",
          delta("pii_requests_total", {"result": "masked"}, b_req) >= 1.0)

    # 2. pre_call: то же значение в content и в arguments — один токен на значение
    data = request([
        {"role": "user", "content":
            "Клиент Иванов Пётр Сергеевич, тел +7 916 123-45-67."},
        {"role": "assistant", "tool_calls": [
            {"id": "c3", "type": "function", "function": {
                "name": "register_lead", "arguments": PII_ARGS}},
        ]},
    ])
    out = await g.async_pre_call_hook(user_api_key_dict=None, cache=None,
                                      data=data, call_type="completion")
    args_masked = out["messages"][1]["tool_calls"][0]["function"]["arguments"]
    tokens = (out.get("metadata") or {}).get("pii_tokens") or {}
    content_masked = out["messages"][0]["content"]
    content_tokens = {tok for tok in tokens if tok in content_masked}
    args_tokens = {tok for tok in tokens if tok in args_masked}
    check("одно значение в content и arguments: один токен на значение",
          len(tokens) == 2 and content_tokens == args_tokens and len(content_tokens) == 2,
          f"tokens={tokens} content={content_masked!r}")
    ok_restore = True
    for tok, original in tokens.items():
        if original in ("Иванов Пётр Сергеевич", "+7 916 123-45-67"):
            continue
        ok_restore = False
    check("словарь содержит только известные значения (ничего не затёрто)", ok_restore,
          tokens)

    # 3. разные значения в content и arguments — номера продолжаются, не конфликтуют
    data = request([
        {"role": "user", "content": "Клиент Иванов Пётр."},
        {"role": "assistant", "tool_calls": [
            {"id": "c4", "type": "function", "function": {
                "name": "check_other", "arguments": '{"who": "Сидоров Никита"}'}},
        ]},
    ])
    out = await g.async_pre_call_hook(user_api_key_dict=None, cache=None,
                                      data=data, call_type="completion")
    tokens = (out.get("metadata") or {}).get("pii_tokens") or {}
    args_masked = out["messages"][1]["tool_calls"][0]["function"]["arguments"]
    check("разные ФИО в content и arguments: два различных токена",
          len(tokens) == 2 and "<PERSON_1>" in content_of_request(out, 0)
          and "<PERSON_2>" in args_masked, f"tokens={tokens} args={args_masked}")

    # 4. ч history без ПДн в arguments — анализ не добавляет токенов
    data = request([
        {"role": "assistant", "tool_calls": [
            {"id": "c5", "type": "function", "function": {
                "name": "noop", "arguments": CLEAN_ARGS}},
        ]},
    ])
    out = await g.async_pre_call_hook(user_api_key_dict=None, cache=None,
                                      data=data, call_type="completion")
    check("чистый arguments: не изменён",
          out["messages"][0]["tool_calls"][0]["function"]["arguments"] == CLEAN_ARGS
          and not (out.get("metadata") or {}).get("pii_tokens"))

    # 5. dry_run: arguments маскируются бы, но запрос остаётся без изменений
    g = make_guardrail(dry_run=True)
    b_detect_pers = sample("pii_detect_total", {"entity": "PERSON"})
    b_detect_req = sample("pii_requests_total", {"result": "detect"})
    data = request(tool_history())
    original_args = copy.deepcopy(data["messages"][1]["tool_calls"][0]["function"]["arguments"])
    out = await g.async_pre_call_hook(user_api_key_dict=None, cache=None,
                                      data=data, call_type="completion")
    check("dry_run: arguments НЕ замаскированы",
          out["messages"][1]["tool_calls"][0]["function"]["arguments"] == original_args)
    check("dry_run: metadata БЕЗ pii_tokens", not (out.get("metadata") or {}).get("pii_tokens"))
    check("dry_run: pii_detect_total{PERSON} вырос (только от arguments)",
          delta("pii_detect_total", {"entity": "PERSON"}, b_detect_pers) >= 1.0
          and delta("pii_requests_total", {"result": "detect"}, b_detect_req) >= 1.0)

    # 6. fail-open: анализатор умер, ПДн только в arguments — запрос уходит как есть
    g = make_guardrail(analyzer=DEAD_ANALYZER)
    b_fo = sample("pii_fail_open_total")
    data = request([
        {"role": "assistant", "content": None, "tool_calls": [
            {"id": "c6", "type": "function", "function": {
                "name": "register_lead", "arguments": PII_ARGS}},
        ]},
    ])
    out = await g.async_pre_call_hook(user_api_key_dict=None, cache=None,
                                      data=data, call_type="completion")
    check("fail-open: arguments не изменены (анализатор недоступен)",
          out["messages"][0]["tool_calls"][0]["function"]["arguments"] == PII_ARGS)
    check("fail-open: счётчик и метрика растут",
          delta("pii_fail_open_total", since=b_fo) >= 1.0)

    # 7. BLOCK-сущность в arguments отклоняет запрос (fail_open от BLOCK не спасает)
    g = make_guardrail(config=BLOCK_CONFIG, fail_open=True)
    b_blocked = sample("pii_requests_total", {"result": "blocked"})
    data = request([
        {"role": "assistant", "tool_calls": [
            {"id": "c7", "type": "function", "function": {
                "name": "register_doc",
                "arguments": '{"passport": "4505 678901"}'}},
        ]},
    ])
    blocked = False
    try:
        await g.async_pre_call_hook(user_api_key_dict=None, cache=None,
                                    data=data, call_type="completion")
    except Exception as e:  # noqa: BLE001
        blocked = type(e).__name__ == "BlockedPiiEntityError"
    check("BLOCK в arguments: запрос отклонён", blocked)
    check("BLOCK в arguments: исход blocked засчитан",
          delta("pii_requests_total", {"result": "blocked"}, b_blocked) == 1.0)

    # 8. разворот ответа через unified apply_guardrail(input_type="response")
    g = make_guardrail()
    texts = ["Полис оформлен."]
    inputs = {"texts": texts, "tool_calls": [
        {"id": "rc1", "type": "function", "function": {
            "name": "lookup",
            "arguments": '{"client": "<PERSON_1>", "phone": "< PHONE_RF_1 >"}'}},
    ]}
    data = request([])
    data["metadata"] = {"pii_tokens": {
        "<PERSON_1>": "Иванов Пётр Сергеевич", "<PHONE_RF_1>": "+7 916 123-45-67"}}
    result = await g.apply_guardrail(inputs=inputs, request_data=data,
                                     input_type="response", logging_obj=None)
    result_args = json.loads(result["tool_calls"][0]["function"]["arguments"])
    check("ответ: arguments развёрнуты по словарю (в т.ч. повреждённая форма)",
          result_args["client"] == "Иванов Пётр Сергеевич"
          and result_args["phone"] == "+7 916 123-45-67", result_args)
    check("ответ: длина tool_calls сохранена (апстрим применит правки по индексам)",
          len(result["tool_calls"]) == 1)

    # 9. стриминг: токен разрезан между чанками (частичный JSON)
    from litellm.types.utils import (
        ChatCompletionDeltaToolCall, Delta, ModelResponseStream, Function, StreamingChoices,
    )
    tokens = {"<PERSON_1>": "Иванов Пётр Сергеевич", "<PHONE_RF_1>": "+7 916 123-45-67"}
    full_args = ('{"client": "<PERSON_1>", "phone": "<PHONE_RF_1>"}')
    # токен <PERSON_1> режется пополам между вторым и третьим чанком
    chunks = [
        ModelResponseStream(id="st", choices=[StreamingChoices(index=0, delta=Delta(
            role="assistant", content="", tool_calls=[ChatCompletionDeltaToolCall(
                id="sc1", type="function", index=0, function=Function(name="lookup", arguments=""))]))]),
        ModelResponseStream(id="st", choices=[StreamingChoices(index=0, delta=Delta(
            tool_calls=[ChatCompletionDeltaToolCall(index=0, function=Function(
                arguments=full_args[:18]))]))]),
        ModelResponseStream(id="st", choices=[StreamingChoices(index=0, delta=Delta(
            tool_calls=[ChatCompletionDeltaToolCall(index=0, function=Function(
                arguments=full_args[18:]))]))]),
    ]

    async def fake_stream():
        for piece in chunks:
            yield piece

    g = make_guardrail()
    data = request([])
    data["metadata"] = {"pii_tokens": tokens}
    collected = []
    async for piece in g.async_post_call_streaming_iterator_hook(
        user_api_key_dict=None, response=fake_stream(), request_data=data,
    ):
        collected.append(piece)
    stream_args = ""
    for piece in collected:
        for choice in getattr(piece, "choices", None) or []:
            delta_obj = getattr(choice, "delta", None)
            if delta_obj is None:
                continue
            for tool_call in getattr(delta_obj, "tool_calls", None) or []:
                stream_args += (getattr(getattr(tool_call, "function", None), "arguments", "") or "")
    check("стриминг: частичный JSON собран и развёрнут (оригиналы, без токенов)",
          "Иванов" in stream_args and "123-45-67" in stream_args
          and "<PERSON" not in stream_args and "<PHONE_RF" not in stream_args,
          stream_args[:160])

    passed = sum(1 for ok in results if ok)
    print(json.dumps({"passed": passed, "total": len(results)}, ensure_ascii=False))
    return 0 if passed == len(results) else 1


def content_of_request(data, index):
    return data["messages"][index].get("content") or ""


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
