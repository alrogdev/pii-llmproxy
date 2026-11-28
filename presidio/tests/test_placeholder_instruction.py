#!/usr/bin/env python3
"""Юнит-проверка system-инструкции про плейсхолдеры (S2).

Двухрежимная, как продакшн-импорты в presidio_failopen.py:
  * в контейнере litellm файлы лежат пакетом guardrails.* в /app/guardrails:
    python3 /app/guardrails/../tests не нужен — запуск
    `docker exec litellm-litellm-1 python - < presidio/tests/test_placeholder_instruction.py`
    или docker cp + exec (пакет guardrails.* в sys.path контейнера);
  * на голом python3 локально litellm отсутствует — ставим минимальные
    заглушки импортов (класс-база, логгер, исключение): проверяется логика
    хелпера, а не litellm.

  python3 presidio/tests/test_placeholder_instruction.py
"""

from __future__ import annotations

import logging
import sys
import types

if "litellm" not in sys.modules:
    try:
        import litellm  # noqa: F401  (в контейнере шлюза есть)
    except ModuleNotFoundError:
        # --- голая среда: заглушки импортов presidio_failopen ---------------
        def _module(name, **attrs):
            mod = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(mod, key, value)
            sys.modules[name] = mod
            return mod

        class _StubBase:  # OPTIONAL_PresidioPIIMasking
            def __init__(self, **kwargs):
                self._stub_kwargs = kwargs
                self.guardrail_provider = "presidio"
                # поля, к которым обращается конструктор FailOpenPresidioPII
                self.timeout = self.mock_redacted_text = self.presidio_analyzer_api_base = None

        blocked = type("BlockedPiiEntityError", (Exception,), {})

        class _Enum:
            pre_call = "pre_call"
            post_call = "post_call"

        _module("litellm")
        _module("litellm._logging", verbose_proxy_logger=logging.getLogger("stub"))
        _module("litellm.exceptions", BlockedPiiEntityError=blocked)
        _module(
            "litellm.integrations",
            custom_logger=_module(
                "litellm.integrations.custom_logger", CustomLogger=object
            ),
        )
        _module(
            "litellm.proxy.guardrails.guardrail_hooks.presidio",
            OPTIONAL_PresidioPIIMasking=_StubBase,
        )
        _module("litellm.types", guardrails=_module("litellm.types.guardrails", GuardrailEventHooks=_Enum))

try:  # контейнер: наш каталог смонтирован как /app/guardrails (пакет guardrails)
    from guardrails.presidio_failopen import (  # type: ignore[no-redef]
        FailOpenPresidioPII,
        _PLACEHOLDER_MARKER,
    )
    from guardrails.presidio_metrics import (  # type: ignore[no-redef]
        get_sample,
    )
except ModuleNotFoundError:
    # голая среда: каталог litellm/guardrails импортируется по-плоскому
    sys.path.insert(0, "litellm/guardrails")
    sys.path.insert(0, "../litellm/guardrails")
    from presidio_failopen import (  # type: ignore[no-redef]
        FailOpenPresidioPII,
        _PLACEHOLDER_MARKER,
    )
    from presidio_metrics import get_sample  # type: ignore[no-redef]

ok = []


def step(name, cond):
    ok.append(bool(cond))
    print(f"[{'OK  ' if cond else 'FAIL'}] {name}")


def main() -> int:
    # warm_up=False, адреса пустые — прогрев не стартует, сеть не трогаем.
    g = FailOpenPresidioPII(guardrail_name="t", warm_up=False, wait_for_analyzer=False)
    step("по умолчанию инструкция включена", g.placeholder_instruction is True)

    data = {
        "metadata": {"pii_tokens": {"<PERSON_1>": "Иванов"}},
        "messages": [{"role": "user", "content": "текст <PERSON_1>"}],
    }
    g._maybe_add_placeholder_instruction(data)
    step(
        "system добавлен при токенах",
        len(data["messages"]) == 2 and data["messages"][1]["role"] == "system",
    )
    step("в тексте есть метка", _PLACEHOLDER_MARKER in data["messages"][1]["content"])
    step(
        "в тексте есть английская строка",
        "Reuse each label verbatim" in data["messages"][1]["content"],
    )
    step(
        "метрика инкремент",
        get_sample("pii_placeholder_instruction_added_total") == 1,
    )
    g._maybe_add_placeholder_instruction(data)  # повтор — метка уже в system
    step("повтор не дублирует", len(data["messages"]) == 2)

    d2 = {"metadata": {"pii_tokens": {}}, "messages": [{"role": "user", "content": "y"}]}
    g._maybe_add_placeholder_instruction(d2)
    step("без токенов не добавляем", len(d2["messages"]) == 1)

    step("user не изменён", data["messages"][0]["content"] == "текст <PERSON_1>")

    g2 = FailOpenPresidioPII(
        guardrail_name="t2",
        warm_up=False,
        placeholder_instruction_text="Мой текст инструкции.",
    )
    step(
        "маркер дописан к своему тексту",
        g2.placeholder_instruction_text.endswith(_PLACEHOLDER_MARKER)
        and g2.placeholder_instruction_text.startswith("Мой текст"),
    )

    g3 = FailOpenPresidioPII(
        guardrail_name="t3", warm_up=False, placeholder_instruction=False
    )
    d3 = {
        "metadata": {"pii_tokens": {"<PERSON_1>": "X"}},
        "messages": [{"role": "user", "content": "z"}],
    }
    g3._maybe_add_placeholder_instruction(d3)
    step("выключатель отключает", len(d3["messages"]) == 1)

    step(
        "маркер в дефолте ровно один раз",
        g.placeholder_instruction_text.count(_PLACEHOLDER_MARKER) == 1,
    )

    print(f'{{"passed": {sum(1 for c in ok if c)}, "total": {len(ok)}}}')
    return 0 if all(ok) else 1


if __name__ == "__main__":
    sys.exit(main())
