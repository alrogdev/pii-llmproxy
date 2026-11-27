"""Presidio PII-маскировка с fallback на upstream при недоступном анализаторе.

Наследник штатного `OPTIONAL_PresidioPIIMasking` из litellm. Отличие ровно одно:
если Presidio Analyzer/Anonymizer недоступен или вернул невалидный ответ, запрос
уходит провайдеру БЕЗ маскировки (fail-open) вместо ошибки клиенту.

Осознанное решение владельца стенда: доступность важнее обезличивания в момент
аварии Presidio. Цена решения — в момент недоступности Presidio персональные
данные уходят провайдеру в открытом виде; каждый такой случай пишется в лог
предупреждением `presidio-pii-ru: FAIL-OPEN`.

Загружается LiteLLM как кастомный guardrail по пути:
    guardrail: "guardrails.presidio_failopen.FailOpenPresidioPII"
(файл монтируется в /app/guardrails/ рядом с config.yaml).
"""

from __future__ import annotations

from typing import Any

from litellm._logging import verbose_proxy_logger
from litellm.exceptions import BlockedPiiEntityError
from litellm.integrations.custom_logger import CustomLogger
from litellm.proxy.guardrails.guardrail_hooks.presidio import (
    OPTIONAL_PresidioPIIMasking,
)

# Параметры, которые принимает конструктор штатного хука / базового CustomGuardrail.
_ALLOWED_PARAMS: frozenset[str] = frozenset(
    {
        "guardrail_name",
        "event_hook",
        "default_on",
        "mode",
        "timeout",
        "mock_testing",
        "mock_redacted_text",
        "presidio_analyzer_api_base",
        "presidio_anonymizer_api_base",
        "output_parse_pii",
        "apply_to_output",
        "presidio_ad_hoc_recognizers",
        "logging_only",
        "pii_entities_config",
        "presidio_language",
        "presidio_score_thresholds",
        "presidio_entities_deny_list",
        "presidio_analyze_chunk_size_bytes",
        "_callback_role",
    }
)


class FailOpenPresidioPII(OPTIONAL_PresidioPIIMasking):
    """Штатный Presidio-хук, у которого ошибка маскировки не валит запрос."""

    def __init__(self, fail_open: bool = True, **kwargs: Any) -> None:
        self.fail_open = bool(fail_open)
        ignored = {key: kwargs[key] for key in list(kwargs) if key not in _ALLOWED_PARAMS}
        for key in ignored:
            kwargs.pop(key)
        super().__init__(**kwargs)
        if ignored:
            verbose_proxy_logger.info(
                "presidio-pii-ru: параметры вне конструктора проигнорированы: %s",
                sorted(ignored),
            )

    async def async_pre_call_hook(
        self,
        user_api_key_dict: Any,
        cache: Any,
        data: dict,
        call_type: str,
    ) -> dict:
        try:
            return await super().async_pre_call_hook(
                user_api_key_dict=user_api_key_dict,
                cache=cache,
                data=data,
                call_type=call_type,
            )
        except BlockedPiiEntityError:
            # BLOCK-семантика обходиться не должна: если сущность переведут в BLOCK,
            # запрос обязан падать, а не уходить провайдеру.
            raise
        except Exception as e:  # noqa: BLE001 - весь смысл класса в этом перехвате
            if not self.fail_open:
                raise
            verbose_proxy_logger.warning(
                "presidio-pii-ru: FAIL-OPEN — маскировка не выполнена (%s: %s); "
                "запрос уходит провайдеру без обезличивания",
                type(e).__name__,
                e,
            )
            return data

    async def async_post_call_streaming_iterator_hook(
        self,
        user_api_key_dict: Any,
        response: Any,
        request_data: dict,
    ):
        tokens = ((request_data or {}).get("metadata") or {}).get("pii_tokens") or {}
        async for chunk in super().async_post_call_streaming_iterator_hook(
            user_api_key_dict=user_api_key_dict,
            response=response,
            request_data=request_data,
        ):
            self._unmask_reasoning(chunk, tokens)
            yield chunk

    async def async_post_call_success_hook(
        self,
        data: dict,
        user_api_key_dict: Any,
        response: Any,
    ):
        """Fallback: в v1.108.0 unified-путь этот хук у guardrail не вызывает.

        Оставлен на случай возврата LiteLLM к обычному post-call пути; сейчас
        reasoning разворачивают streaming-хук этого класса и `ReasoningUnmasker`.
        """
        response = await super().async_post_call_success_hook(
            data=data,
            user_api_key_dict=user_api_key_dict,
            response=response,
        )
        tokens = ((data or {}).get("metadata") or {}).get("pii_tokens") or {}
        self._unmask_reasoning(response, tokens)
        return response

    async def apply_guardrail(
        self,
        inputs: Any,
        request_data: dict,
        input_type: str = "request",
        logging_obj: Any = None,
    ) -> Any:
        """fail-open на unified-пути + ответ только разворачиваем, но не сканируем.

        Штатный хук при `_callback_role is None` и пустом pii_tokens отправляет
        ответ модели в /analyze (лишний вызов и маскировка сгенерированных ПДн).
        Здесь: response всегда только unmask по сохранённым токенам.
        """
        if input_type == "response":
            tokens = ((request_data or {}).get("metadata") or {}).get("pii_tokens") or {}
            if not tokens:
                # нечего разворачивать и незачем сканировать ответ модели
                return inputs
            try:
                return await super().apply_guardrail(
                    inputs=inputs,
                    request_data=request_data,
                    input_type=input_type,
                    logging_obj=logging_obj,
                )
            except Exception as e:  # noqa: BLE001 - косметика, запрос валить нельзя
                verbose_proxy_logger.warning(
                    "presidio-pii-ru: разворот ответа не выполнен (%s: %s); "
                    "клиент увидит токены вместо оригиналов",
                    type(e).__name__,
                    e,
                )
                return inputs

        try:
            return await super().apply_guardrail(
                inputs=inputs,
                request_data=request_data,
                input_type=input_type,
                logging_obj=logging_obj,
            )
        except BlockedPiiEntityError:
            raise
        except Exception as e:  # noqa: BLE001
            if not self.fail_open:
                raise
            verbose_proxy_logger.warning(
                "presidio-pii-ru: FAIL-OPEN (apply_guardrail, %s) — %s: %s; "
                "текст уходит провайдеру без обезличивания",
                input_type,
                type(e).__name__,
                e,
            )
            return inputs

    def _unmask_reasoning(self, obj: Any, tokens: dict) -> None:
        """Восстановить оригиналы в reasoning_content.

        Штатный хук разворачивает только `choices[].message.content`, поэтому
        у reasoning-моделей клиент видел в рассуждениях сырые токены
        (<PERSON_1>). Тот же словарь токенов применяется к reasoning_content.
        """
        if not tokens:
            return
        for choice in getattr(obj, "choices", None) or []:
            for holder_name in ("message", "delta"):
                holder = getattr(choice, holder_name, None)
                reasoning = getattr(holder, "reasoning_content", None) if holder is not None else None
                if isinstance(reasoning, str) and reasoning:
                    try:
                        setattr(holder, "reasoning_content", self._unmask_pii_text(reasoning, tokens))
                    except Exception as e:  # noqa: BLE001 - косметика, запрос валить нельзя
                        verbose_proxy_logger.debug(
                            "presidio-pii-ru: reasoning не развёрнут (%s: %s)",
                            type(e).__name__,
                            e,
                        )


class ReasoningUnmasker(CustomLogger):
    """Восстанавливает оригиналы в `reasoning_content` нестриминговых ответов.

    Штатный путь (unified `apply_guardrail`) видит только текст сообщения и
    reasoning не разворачивает: у reasoning-моделей клиент получал в
    рассуждениях сырые токены (<PERSON_1>). Логгер читает тот же словарь
    pii_tokens из metadata и правит только reasoning_content; без токенов в
    запросе он ничего не делает и на другие модели не влияет.
    """

    async def async_post_call_success_hook(
        self,
        data: dict,
        user_api_key_dict: Any,
        response: Any,
    ) -> Any:
        tokens = ((data or {}).get("metadata") or {}).get("pii_tokens") or {}
        if not tokens:
            return response
        for choice in getattr(response, "choices", None) or []:
            message = getattr(choice, "message", None)
            reasoning = getattr(message, "reasoning_content", None) if message is not None else None
            if isinstance(reasoning, str) and reasoning:
                try:
                    message.reasoning_content = OPTIONAL_PresidioPIIMasking._unmask_pii_text(
                        reasoning, tokens
                    )
                except Exception as e:  # noqa: BLE001 - косметика
                    verbose_proxy_logger.warning(
                        "presidio-pii-ru: reasoning не развёрнут (%s: %s); "
                        "клиент увидит токены в рассуждениях",
                        type(e).__name__,
                        e,
                    )
        return response


# Инстанс для litellm_settings.callbacks (прокси принимает только инстанс, не класс).
reasoning_unmasker_instance = ReasoningUnmasker()
