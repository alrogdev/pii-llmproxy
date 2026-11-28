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

# Модуль нормализации повреждённых токенов: без зависимостей, поэтому
# импортируется и юнит-тестами вне контейнера. В контейнере файлы лежат
# рядом в /app/guardrails и загружаются пакетом guardrails.*; при прямой
# загрузке файла (тесты, отладка) работает запасной вариант с голым именем.
try:
    from guardrails.presidio_token_normalize import (
        count_unresolved_tokens,
        normalize_and_unmask,
    )
    from guardrails.presidio_metrics import (
        observe_analyze,
        record_fail_open,
        record_masked,
        record_request,
        record_unresolved,
    )
except ImportError:  # pragma: no cover - путь вне контейнера
    from presidio_token_normalize import (  # type: ignore[no-redef]
        count_unresolved_tokens,
        normalize_and_unmask,
    )
    from presidio_metrics import (  # type: ignore[no-redef]
        observe_analyze,
        record_fail_open,
        record_masked,
        record_request,
        record_unresolved,
    )

# Счётчик длительности нужен по монотонным временем: wall clock может
# перескочить (NTP) и дать отрицательную длительность.
import time  # noqa: E402  (импорт рядом с users-модулями, чтобы блок читался)


def _note_success(masked_text: str | None, request_data: dict) -> None:
    """Общая точка учёта удачной маскировки: токены + исход masked.

    Отдельная функция, потому что одна и та же связка вызывается из двух
    путей (unified apply_guardrail и legacy pre-call) — рассинхрон здесь
    дал бы ложные алерты на расхождении счётчиков.
    """
    record_request("masked")
    tokens = ((request_data or {}).get("metadata") or {}).get("pii_tokens") or {}
    record_masked(masked_text if isinstance(masked_text, str) else None, tokens)


def _note_fail_open() -> None:
    """Учёт fail-open ровно рядом с логом: метрика и лог не должны расходиться."""
    record_fail_open()
    record_request("fail_open")


def _unmask_text_with_counter(text: str, pii_tokens: dict[str, str]) -> str:
    """Общее звено разворота для guardrail и ReasoningUnmasker.

    Пропускает текст через нормализацию повреждённых токенов и пишет
    unresolved_tokens в лог, когда после разворота остались токеноподобные
    записи. Ноль остаётся в логах молча: детальные логи стриминга и так
    пишут каждое обращение, счётчик нужен, чтобы инцидент был виден без
    их раскопок.
    """
    try:
        result, unresolved = normalize_and_unmask(text, pii_tokens or {})
    except Exception as e:  # noqa: BLE001 - нормализация не должна ломать разворот
        verbose_proxy_logger.warning(
            "presidio-pii-ru: нормализация токенов не выполнена (%s: %s); "
            "откат на штатный разворот",
            type(e).__name__,
            e,
        )
        result = OPTIONAL_PresidioPIIMasking._unmask_pii_text(text, pii_tokens or {})
        try:
            unresolved = count_unresolved_tokens(result, pii_tokens or {})
        except Exception:  # noqa: BLE001 - счётчик не важнее текста ответа
            unresolved = 0
    if unresolved:
        verbose_proxy_logger.warning(
            "presidio-pii-ru: unresolved_tokens=%d — токеноподобные остатки "
            "в тексте клиента",
            unresolved,
        )
        # Метрика рядом с логом: алерт строится по ней без удержания логов.
        record_unresolved(unresolved)
    return result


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

    @staticmethod
    def _unmask_pii_text(text: str, pii_tokens: dict[str, str]) -> str:
        """Разворот с нормализацией повреждённых токенов + счётчик остатков.

        Почему переопределяем именно здесь: базовый класс зовёт
        `self._unmask_pii_text` на всех путях разворота — обычный ответ
        (`apply_guardrail`/`_process_response_for_pii`), reasoning и стрим
        (стрим собирает чанки и разворачивает собранный текст). Одно
        переопределение чинит все пути разом и прогоняет текст через
        нормализацию повреждённых форм (`< PERSON_1 >`, `&lt;PERSON_1&gt;`,
        `` `<PERSON_1>` ``, `<PERSON 1>`), которую штатный substring-replace
        пропускает. Неразвёрнутые остатки считаются метрикой unresolved_tokens.
        """
        return _unmask_text_with_counter(text, pii_tokens)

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
        started = time.monotonic()
        try:
            result = await super().async_pre_call_hook(
                user_api_key_dict=user_api_key_dict,
                cache=cache,
                data=data,
                call_type=call_type,
            )
        except BlockedPiiEntityError:
            # BLOCK-семантика обходиться не должна: если сущность переведут в BLOCK,
            # запрос обязан падать, а не уходить провайдеру.
            record_request("blocked")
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
            _note_fail_open()
            return data
        observe_analyze(time.monotonic() - started)
        # Legacy pre-call возвращает data целиком: замаскированный текст сидит
        # внутри messages, достоверно посчитать вхождения нельзя — по токену.
        _note_success(None, result if isinstance(result, dict) else data)
        return result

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

        started = time.monotonic()
        try:
            result = await super().apply_guardrail(
                inputs=inputs,
                request_data=request_data,
                input_type=input_type,
                logging_obj=logging_obj,
            )
        except BlockedPiiEntityError:
            record_request("blocked")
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
            _note_fail_open()
            return inputs
        observe_analyze(time.monotonic() - started)
        # В unified-пути на стенде сюда попадает замаскированный текст запроса
        # (строка), поэтому вхождения токенов считаем по нему честно.
        _note_success(result, request_data)
        return result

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
                    # общий путь с нормализацией: модель портит токены и в
                    # рассуждениях, а не только в содержимом ответа
                    message.reasoning_content = _unmask_text_with_counter(reasoning, tokens)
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
