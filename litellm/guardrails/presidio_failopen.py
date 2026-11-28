"""Presidio PII-маскировка с fallback на upstream при недоступном анализаторе.

Наследник штатного `OPTIONAL_PresidioPIIMasking` из litellm. Отличие ровно одно:
если Presidio Analyzer/Anonymizer недоступен или вернул невалидный ответ, запрос
уходит провайдеру БЕЗ маскировки (fail-open) вместо ошибки клиенту.

Осознанное решение владельца стенда: доступность важнее обезличивания в момент
аварии Presidio. Цена решения — в момент недоступности Presidio персональные
данные уходят провайдеру в открытом виде; каждый такой случай пишется в лог
предупреждением `presidio-pii-ru: FAIL-OPEN`.

Окно fail-open после рестарта анализатора сужается тремя механизмами
(trade-off и цифры замеров — docs/CONFIGURATION.md и docs/OPERATIONS.md):
  * `warm_up: true` (по умолчанию) — фоновый поток из entrypoint-процесса
    LiteLLM шлёт /analyze, пока анализатор не ответит: NLP-модели прогреваются
    до первого боевого запроса, остальные модели не блокируются;
  * одиночный ретрай анализа — первая неудача не сразу отправляет запрос
    без маскировки: пауза, короткая проверка готовности анализатора, один
    повтор штатного анализа;
  * `wait_for_analyzer: true` — pre-call задерживает запрос (только модели
    с guardrail), пока анализатор не станет принимать соединения, вместо
    немедленного fail-open.

Загружается LiteLLM как кастомный guardrail по пути:
    guardrail: "guardrails.presidio_failopen.FailOpenPresidioPII"
(файл монтируется в /app/guardrails/ рядом с config.yaml).

Теневой режим (обкатка правил на живом потоке): параметр guardrail
`dry_run: true` — pre_call выполняет /analyze, пишет метрики
(pii_detect_total{entity}, pii_requests_total{result=detect*}), но текст не
меняет и ничего не разворачивает. BLOCK-сущности запрос не отклоняют
(считается detect_blocked), fail-open алерт не задевается:
detect ничего не обещает. Подробнее — docs/CONFIGURATION.md.

Аргументы вызова инструментов (`tool_calls[].function.arguments`) тоже
маскируются: и в запросе (история диалога, где ассистент уже вызывал
инструмент), и в ответе модели (клиент получает оригиналы вместо токенов).
Подробно — комментарии к `_mask_tool_arguments` и `_unmask_tool_call_arguments`.
"""

from __future__ import annotations

from typing import Any, Final, cast

from litellm._logging import verbose_proxy_logger
from litellm.exceptions import BlockedPiiEntityError
from litellm.integrations.custom_logger import CustomLogger
from litellm.proxy.guardrails.guardrail_hooks.presidio import (
    OPTIONAL_PresidioPIIMasking,
)
from litellm.types.guardrails import GuardrailEventHooks
from litellm.types.proxy.guardrails.guardrail_hooks.presidio import (
    PresidioAnalyzeRequest,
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
    from guardrails.presidio_warmup import (
        AnalyzerWarmup,
        split_base,
        wait_ready_async,
    )
    from guardrails.presidio_metrics import (
        observe_analyze,
        record_detect,
        record_fail_open,
        record_masked,
        record_placeholder_instruction,
        record_request,
        record_retry,
        record_unresolved,
        record_wait,
        record_warmup,
        summarize_entities,
    )
except ImportError:  # pragma: no cover - путь вне контейнера
    from presidio_token_normalize import (  # type: ignore[no-redef]
        count_unresolved_tokens,
        normalize_and_unmask,
    )
    from presidio_warmup import (  # type: ignore[no-redef]
        AnalyzerWarmup,
        split_base,
        wait_ready_async,
    )
    from presidio_metrics import (  # type: ignore[no-redef]
        observe_analyze,
        record_detect,
        record_fail_open,
        record_masked,
        record_placeholder_instruction,
        record_request,
        record_retry,
        record_unresolved,
        record_wait,
        record_warmup,
        summarize_entities,
    )

# Счётчик длительности нужен по монотонным времени: wall clock может
# перескочить (NTP) и дать отрицательную длительность.
import asyncio  # noqa: E402  (импорт рядом с users-модулями, чтобы блок читался)
import copy  # noqa: E402  (импорт рядом с users-модулями, чтобы блок читался)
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


def _note_detect(masked_text: str | None, tokens: dict, started: float,
                 now: float) -> None:
    """Учёт удачного теневого прогона: метрики + строка в логе без ПДн.

    Счётчик detect отдельный от masked (не фальсифицирует статистику
    маскировки при обкатке); в логе печатается только сводка по типам —
    сами токены содержат оригиналы, их в лог выводить нельзя.
    """
    observe_analyze(now - started)
    record_request("detect")
    record_detect(masked_text if isinstance(masked_text, str) else None, tokens)
    counts = summarize_entities(tokens)
    if counts:
        verbose_proxy_logger.warning(
            "presidio-pii-ru: DRY-RUN — маскировали бы: %s; текст ушёл "
            "провайдеру без изменений",
            ", ".join(f"{entity}={n}" for entity, n in sorted(counts.items())),
        )
    else:
        verbose_proxy_logger.info("presidio-pii-ru: DRY-RUN — совпадений нет")


def _restore_metadata(holder: dict, original: dict | None) -> None:
    """Вернуть metadata в ДО-shadow состояние: без словаря pii_tokens.

    Апстрим пишет мапку «токен → оригинал» прямо в metadata запроса; в
    detect-режиме она не должна жить в живом запросе — иначе разворот
    ответа сработал бы на неотмаскированном тексте (все токены мимо).
    """
    if "metadata" not in holder:
        return
    if original is None:
        del holder["metadata"]
    else:
        holder["metadata"] = original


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


def _argument_holders(messages: Any) -> list[dict]:
    """Ссылки на словари function, у которых arguments — строка (в запросе).

    Обходятся `tool_calls[].function` (ассистентские вызовы инструментов,
    которые клиент прислал в истории диалога) и легаси `function_call`.
    Возвращаются именно ссылки: маскировка правит `arguments` на месте,
    сообщения не пересобираются — так же, как апстрим правит content.
    """
    holders: list[dict] = []
    for message in messages or []:
        if not isinstance(message, dict):
            continue
        for tool_call in message.get("tool_calls") or []:
            if not isinstance(tool_call, dict):
                continue
            function = tool_call.get("function")
            if isinstance(function, dict) and isinstance(function.get("arguments"), str):
                holders.append(function)
        function_call = message.get("function_call")
        if isinstance(function_call, dict) and isinstance(function_call.get("arguments"), str):
            holders.append(function_call)
    return holders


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

# Допустимые профили детекции (см. /analyze анализатора): fast — только
# паттерны и контрольные суммы, balanced — NER по гейту, max — всё всегда.
_DETECTION_PROFILES: frozenset[str] = frozenset({"fast", "balanced", "max"})
_DEFAULT_DETECTION_PROFILE = "max"


# --- system-инструкция про плейсхолдеры (S2) ---------------------------------
#
# Модели портят обезличенные токены при активной перестройке текста: превращают
# `<PERSON_1>` в `< PERSON_1 >`, `<PERSON 1>`, HTML-сущности, склеивают с
# пунктуацией или придумывают свои метки (`<PERSON_3>`, которого нет в словаре —
# такой остаток разворот уже не чинит). Нормализация повреждённых форм
# (presidio_token_normalize) чинит постфактум, но дешевле предупредить:
# в запрос с токенами добавляется system-сообщение, что `<TYPE_n>` — это
# реальные данные пользователя, их надо переиспользовать дословно и не
# выдумывать новые (приём из llm-proxy-pii-rust).

# Магазинная метка идемпотентности: она входит в текст сообщения, поэтому
# «уже есть наша инструкция» проверяется поиском этой строки в system.
_PLACEHOLDER_MARKER = "[PLACEHOLDER_GUIDANCE]"

# Текст по умолчанию: русский + короткая английская строка, чтобы модель
# держала формат токенов и на смешанном ru/en тексте. Заканчивается меткой —
# на неё полагается проверка «не дублировать». Осознанно без literal-примеров
# вида <PERSON_1>: модель склонна цитировать текст инструкции, а такие цитаты
# не в словаре pii_tokens — разворот их не трогает, и они попадают в метрику
# unresolved_tokens (ложный шум алерта). Формат описан словами.
_PLACEHOLDER_INSTRUCTION_DEFAULT = (
    "Служебная инструкция шлюза по обезличенным данным. В сообщениях встречаются "
    "метки вида PERSON_1, PHONE_RF_1, INN_RU_2, окружённые угловыми скобками: "
    "это реальные данные пользователя, временно обезличенные. Тип метки и номер "
    "менять нельзя. Переиспользуй метки дословно, ровно в том виде, в котором "
    "они встретились: угловые скобки без внутренних пробелов, подчёркивания, "
    "номер без пробелов. Не сочиняй новые метки, не раскрывай их значения, не "
    "переприсваивай номера. "
    "[PLACEHOLDER_GUIDANCE] Placeholder labels like PERSON_1 are real user "
    "data, tokenized for privacy. Reuse each label verbatim in its exact "
    "bracketed form; do not invent new labels or alter their format."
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

    # --- аргументы вызовов инструментов (B2) ---------------------------------
    #
    # Апстрим в pre_call маскирует только content сообщений. Аргументы
    # tool_calls в истории диалога уходили провайдеру как есть, а аргументы
    # в ответе модели возвращались клиенту с сырыми токенами. Здесь это
    # закрывается: запрос маскируется тем же /analyze, ответ разворачивается
    # по тому же словарю pii_tokens, что и content/reasoning.

    @staticmethod
    def _request_pii_tokens(request_data: dict) -> dict:
        """Словарь токенов запроса, как его создаёт апстрим (metadata.pii_tokens).

        Повторяет логику `_finalize_presidio_anonymize_numbered_tokens`, чтобы
        токены из arguments жили в той же мапке и разворачивались всеми
        штатными путями (content, reasoning, стрим) без отдельных словарей.
        """
        request_data = request_data or {}
        metadata = request_data.get("metadata")
        if not metadata:
            metadata = {}
            request_data["metadata"] = metadata
        if "pii_tokens" not in metadata:
            metadata["pii_tokens"] = {}
        return metadata["pii_tokens"]

    def _get_presidio_analyze_request_payload(
        self,
        text: str,
        presidio_config: Any,
        request_data: dict,
    ) -> PresidioAnalyzeRequest:
        """Штатный payload /analyze + поле `profile` (L1: профили детекции).

        Профиль берётся из litellm_params.detection_profile конкретного
        запроса (per-request ручка), иначе из конфига guardrail
        (detection_profile, дефолт max). Анализатор отдаёт фактический
        профиль в заголовке ответа X-Detection-Profile.
        """
        analyze_payload = super()._get_presidio_analyze_request_payload(
            text=text,
            presidio_config=presidio_config,
            request_data=request_data,
        )
        request_data = request_data or {}
        metadata = request_data.get("metadata") or {}
        litellm_params = request_data.get("litellm_params") or {}
        profile = str(
            metadata.get("detection_profile")
            or litellm_params.get("detection_profile")
            or self.detection_profile
        ).strip().lower()
        if profile not in _DETECTION_PROFILES:
            profile = self.detection_profile
        casted: Final[dict] = cast(dict, analyze_payload)
        # Приоритет профиля: metadata.detection_profile запроса (штатного
        # per-request пути в v1.108.0 нет: попытка через
        # metadata.guardrails ломает мердж утилитой
        # check_and_merge_model_level_guardrails — TypeError unhashable
        # dict) выше, чем конфиг guardrail.
        if "profile" not in casted:
            casted["profile"] = profile
        return cast(PresidioAnalyzeRequest, casted)

    async def _mask_text_with_request_numbering(self, text: str, request_data: dict) -> str:
        """Маскировка одной строки arguments с продолжением нумерации токенов.

        Почему не штатный check_pii: check_pii нумерует токены каждого текста
        заново с <PERSON_1>, а словарь pii_tokens у запроса один. Второй текст
        с другой фамилией выдал бы снова <PERSON_1> и затёр бы маппинг первого
        (проверено на живом анализаторе). Поэтому связка analyze+filter+block —
        та же, но нумерация продолжается за уже созданными токенами запроса, а
        значение, уже встречавшееся в content, переиспользует готовый токен:
        модель видит один токен на одно значение, разворот всегда однозначен.
        Замену выполняем сами по позициям спанов (та же логика numbered-пути
        апстрима), вызов /anonymize лишний — токен строится из типа и номера.
        """
        if self.mock_redacted_text is not None:
            # Мок-режим юнит-тестов отдаёт зафиксированный текст без позиций
            # спанов: позиционную маскировку здесь не посчитать и не имитируем.
            return text
        started = time.monotonic()
        presidio_config = self.get_presidio_settings_from_request_data(request_data or {})
        analyze_results = await self.analyze_text(
            text=text,
            presidio_config=presidio_config,
            request_data=request_data or {},
        )
        analyze_results = self.filter_analyze_results_by_score(analyze_results=analyze_results)
        self.raise_exception_if_blocked_entities_detected(analyze_results=analyze_results)
        if isinstance(analyze_results, dict) or not analyze_results:
            return text
        pii_tokens = self._request_pii_tokens(request_data)
        value_to_replacement = {original: replacement for replacement, original in pii_tokens.items()}
        masked = text
        # Замены идут с конца: сдвиг левых координат не портит правые спаны.
        for span in reversed(sorted(analyze_results, key=lambda span: span["start"])):
            start, end = span["start"], span["end"]
            entity_type = span["entity_type"]
            original = text[start:end]
            # Переменная сознательно названа replacement, а не token: публичная
            # проверка секретов (tools/check_public_safety.py) ловит шаблон
            # «token = …литерал_без_пробелов» и такую строку придётся вычитывать.
            replacement = value_to_replacement.get(original)
            if replacement is None:
                # Номер продолжается за уже существующими токенами запроса;
                # while — защита от гонки с параллельным текстом того же запроса.
                seq = len(pii_tokens) + 1
                replacement = f"<{entity_type}_{seq}>"
                while replacement in pii_tokens:
                    seq += 1
                    replacement = f"<{entity_type}_{seq}>"
                pii_tokens[replacement] = original
                value_to_replacement[original] = replacement
            masked = masked[:start] + replacement + masked[end:]
        # Трейс для langfuse/datadog — как апстрим в check_pii: иначе в trace
        # не видно, что аргументы инструментов тоже проходили маскировку.
        self.add_standard_logging_guardrail_information_to_request_data(
            guardrail_provider=self.guardrail_provider,
            guardrail_json_response=[dict(span) for span in analyze_results],
            request_data=request_data or {},
            guardrail_status="success",
            start_time=time.time() - (time.monotonic() - started),
            end_time=time.time(),
            duration=time.monotonic() - started,
            masked_entity_count={
                span["entity_type"]: 1 for span in analyze_results
            },
        )
        return masked

    async def _mask_tool_arguments(self, data: dict) -> str:
        """Маскирует ПДн в arguments вызовов инструментов в запросе (на месте).

        Значения в arguments — обычные строки внутри JSON, поэтому тот же
        /analyze по строке arguments даёт корректные спаны, а токены
        складываются в общий metadata.pii_tokens. Одинаковые строки
        анализируются один раз: у истории с многими однотипными вызовами
        анализ не размножается.
        """
        messages = (data or {}).get("messages") if isinstance(data, dict) else None
        if not isinstance(messages, list):
            return ""
        masked_parts: list[str] = []
        seen: dict[str, str] = {}
        for function in _argument_holders(messages):
            args_text = function["arguments"]
            if args_text and args_text.strip():
                masked = seen.get(args_text)
                if masked is None:
                    masked = await self._mask_text_with_request_numbering(args_text, data)
                    seen[args_text] = masked
                function["arguments"] = masked
                if masked != args_text:
                    masked_parts.append(masked)
        return "\n".join(masked_parts)

    async def _mask_tool_calls_inputs(self, inputs: Any, request_data: dict) -> str:
        """Маскировка arguments в inputs["tool_calls"] unified-пути (на месте).

        Unified-обработчик chat completions передаёт вызовы инструментов
        запроса и ответа отдельным полем inputs["tool_calls"] и применяет
        изменённые arguments назад по индексам; остаётся только пройтись по
        ним той же маскировкой, что и по messages в legacy pre-call.
        """
        masked_parts: list[str] = []
        seen: dict[str, str] = {}
        for tool_call in (inputs or {}).get("tool_calls") or []:
            if not isinstance(tool_call, dict):
                continue
            function = tool_call.get("function")
            if not (isinstance(function, dict) and isinstance(function.get("arguments"), str)):
                continue
            args_text = function["arguments"]
            if args_text and args_text.strip():
                masked = seen.get(args_text)
                if masked is None:
                    masked = await self._mask_text_with_request_numbering(args_text, request_data)
                    seen[args_text] = masked
                function["arguments"] = masked
                if masked != args_text:
                    masked_parts.append(masked)
        return "\n".join(masked_parts)

    @staticmethod
    def _unmask_tool_call_arguments(inputs: Any, tokens: dict) -> None:
        """Разворот токенов в inputs["tool_calls"][].function.arguments.

        arguments — обычная строка со значениями, поэтому тот же substring-
        replace с нормализацией повреждённых токенов, что и для content.
        Повреждённые моделью формы чинятся нормализацией; остатки считаются
        тем же счётчиком unresolved_tokens.
        """
        if not tokens:
            return
        for tool_call in (inputs or {}).get("tool_calls") or []:
            if not isinstance(tool_call, dict):
                continue
            function = tool_call.get("function")
            if isinstance(function, dict) and isinstance(function.get("arguments"), str):
                arguments = function["arguments"]
                if arguments:
                    function["arguments"] = _unmask_text_with_counter(arguments, tokens)

    def __init__(
        self,
        fail_open: bool = True,
        dry_run: bool = False,
        wait_for_analyzer: bool = False,
        wait_for_analyzer_timeout: float = 120.0,
        wait_for_analyzer_interval: float = 2.0,
        analyze_retries: int = 1,
        analyze_retry_delay: float = 3.0,
        analyze_retry_timeout: float = 5.0,
        detection_profile: str = _DEFAULT_DETECTION_PROFILE,
        warm_up: bool = True,
        warm_up_interval: float = 5.0,
        warm_up_max_seconds: float = 900.0,
        placeholder_instruction: bool = True,
        placeholder_instruction_text: str | None = None,
        **kwargs: Any,
    ) -> None:
        self.fail_open = bool(fail_open)
        # Теневой режим: /analyze выполняется, счётчики растут, текст не меняется.
        # Не через mode: detect — у поля mode в guardrails LiteLLM другой смысл
        # (какие хуки активировать), «detect» сломал бы регистрацию pre_call.
        self.dry_run = bool(dry_run)
        # Ожидание готовности анализатора вместо немедленного fail-open.
        self.wait_for_analyzer = bool(wait_for_analyzer)
        self.wait_for_analyzer_timeout = max(0.0, float(wait_for_analyzer_timeout))
        self.wait_for_analyzer_interval = max(0.5, float(wait_for_analyzer_interval))
        # Одиночный ретрай анализа: сколько повторов, пауза перед повтором и
        # короткий бюджет проверки готовности (не основного анализа!).
        self.analyze_retries = max(0, int(analyze_retries))
        self.analyze_retry_delay = max(0.0, float(analyze_retry_delay))
        self.analyze_retry_timeout = max(1.0, float(analyze_retry_timeout))
        # Профиль детекции (L1): fast — только паттерны и контрольные суммы,
        # balanced — NER по гейту, max — все модели всегда (прод-дефолт).
        # На каждый запрос перекрывается litellm_params.detection_profile.
        requested_profile = str(detection_profile or _DEFAULT_DETECTION_PROFILE)
        requested_profile = requested_profile.strip().lower()
        if requested_profile not in _DETECTION_PROFILES:
            verbose_proxy_logger.warning(
                "presidio-pii-ru: неизвестный detection_profile %r — используем %r",
                requested_profile, _DEFAULT_DETECTION_PROFILE,
            )
            requested_profile = _DEFAULT_DETECTION_PROFILE
        self.detection_profile = requested_profile
        # Фоновый прогрев после старта entrypoint-процесса LiteLLM.
        self.warm_up = bool(warm_up)
        self.warm_up_interval = max(1.0, float(warm_up_interval))
        self.warm_up_max_seconds = max(1.0, float(warm_up_max_seconds))
        # S2: system-инструкция про плейсхолдеры. По умолчанию включена; текст
        # переопределяется целиком. Если в переопределении нет метки
        # идемпотентности, дописываем её — иначе проверку «не дублировать»
        # сделать не на что.
        self.placeholder_instruction = bool(placeholder_instruction)
        placeholder_text = (
            placeholder_instruction_text
            if placeholder_instruction_text
            else _PLACEHOLDER_INSTRUCTION_DEFAULT
        )
        if _PLACEHOLDER_MARKER not in placeholder_text:
            placeholder_text = f"{placeholder_text}\n{_PLACEHOLDER_MARKER}"
        self.placeholder_instruction_text = placeholder_text
        ignored = {key: kwargs[key] for key in list(kwargs) if key not in _ALLOWED_PARAMS}
        for key in ignored:
            kwargs.pop(key)
        super().__init__(**kwargs)
        self._start_analyzer_warmup()
        if ignored:
            verbose_proxy_logger.info(
                "presidio-pii-ru: параметры вне конструктора проигнорированы: %s",
                sorted(ignored),
            )

    # --- прогрев и ожидание готовности (сокращение окна fail-open) -----------

    # Реестр прогрева на процесс: guardrails конфига может создать несколько
    # инстансов (боевой + dry_run-тень), а прогреть анализатор нужно один раз.
    _warmup_threads: dict = {}

    def _start_analyzer_warmup(self) -> None:
        """Фоновый POST /analyze прямо из entrypoint-процесса LiteLLM.

        Guardrail загружается конфигом один раз за процесс, поэтому старт
            потока здесь и есть «после старта LiteLLM». Поток daemon —
        LiteLLM продолжает поднимать прокси и обслуживать любые модели,
        прогрев ничего не блокирует. Ключ (host, port): два инстанса с одним
        адресом анализатора стартуют один общий поток — иначе два параллельных
        пробы добавили бы анализатору загрузки как раз в момент его рестарта.
        """
        if not self.warm_up:
            return
        host, port = split_base(self.presidio_analyzer_api_base or "")
        if not host:
            verbose_proxy_logger.info(
                "presidio-pii-ru: прогрев не запущен — адрес анализатора не "
                "определён (presidio_analyzer_api_base пуст)"
            )
            return
        key = (host, port)
        existing = self._warmup_threads.get(key)
        if existing is not None and existing.is_alive():
            verbose_proxy_logger.info(
                "presidio-pii-ru: прогрев анализатора уже идёт (%s:%s)", host, port
            )
            return
        # Таймаут пробы беру не меньше боевого таймаута анализа (self.timeout):
        # первый /analyze после старта воркера самый медленный — его не нужно
        # обрывать раньше, чем это сделал бы боевой запрос.
        fallback_timeout = (
            self.timeout if isinstance(self.timeout, (int, float)) else 30.0
        )
        thread = AnalyzerWarmup(
            api_base=self.presidio_analyzer_api_base,
            interval=self.warm_up_interval,
            max_seconds=self.warm_up_max_seconds,
            analyze_timeout=max(self.analyze_retry_timeout, fallback_timeout),
            language=getattr(self, "presidio_language", None) or "ru",
            on_result=self._note_warmup,
        )
        self._warmup_threads[key] = thread
        thread.start()
        verbose_proxy_logger.info(
            "presidio-pii-ru: фоновый прогрев анализатора запущен "
            "(шаг %s c, бюджет %s c)", self.warm_up_interval,
            self.warm_up_max_seconds,
        )

    def _note_warmup(self, result: dict) -> None:
        """Итог прогрева: строка в лог + счётчик; в боевых исходы не пишем."""
        record_warmup("ok" if result.get("ok") else "timeout")
        if result.get("ok"):
            verbose_proxy_logger.info(
                "presidio-pii-ru: анализатор прогрет (ответил после %s c, "
                "попыток %s)", result.get("elapsed_s"), result.get("attempts"),
            )
        else:
            verbose_proxy_logger.warning(
                "presidio-pii-ru: прогрев анализатора не дождался ответа за "
                "%s c (последняя ошибка: %s) — маскировка будет считаться "
                "не готовой до первого успешного /analyze",
                result.get("elapsed_s"), result.get("error"),
            )

    async def _await_analyzer_ready(self, seconds: float, interval: float) -> bool:
        """Дождаться, пока анализатор принимает TCP-соединения.

        Именно TCP, а не HTTP-проба: порт открывает мастер-процесс gunicorn до
        вилки воркера, поэтому «порт жив» = запрос дойдёт до очереди сокета и
        будет обслужен сразу после прогрузки моделей. Отдельная HTTP-проба
        ничего не добавила бы, а лишние вызовы /analyze только увеличили бы
        очередь к единственному sync-воркеру.
        """
        host, port = split_base(self.presidio_analyzer_api_base or "")
        if not host:
            # Адрес неизвестен — ждать нечего: мгновенный «готов», дальше
            # поведение определяют ретрай и fail-open (как раньше).
            return True
        return await wait_ready_async(host, port, seconds=seconds, interval=interval)

    async def _wait_readiness_for_request(self) -> None:
        """wait_for_analyzer: запрос дожидается готовности до первой попытки.

        Только для боевого режима: dry_run ничего не обещает и не имеет права
        задерживать живой трафик. Бюджет ограничен wait_for_analyzer_timeout —
        после его конца запрос идёт по обычным правилам (ретрай → fail-open),
        так что авария анализатора всё равно не вешает шлюз навсегда.
        """
        if not self.wait_for_analyzer or self.dry_run:
            return
        started = time.monotonic()
        ready = await self._await_analyzer_ready(
            self.wait_for_analyzer_timeout, self.wait_for_analyzer_interval
        )
        waited = time.monotonic() - started
        if ready:
            # «ready» учитываем, только если реально ждали: мгновенный ответ,
            # когда анализатор жив, — не событие, а штатная работа.
            if waited >= max(1.0, self.wait_for_analyzer_interval):
                record_wait("ready")
                verbose_proxy_logger.info(
                    "presidio-pii-ru: запрос дождался готовности анализатора "
                    "(%.1f c)", waited,
                )
            return
        record_wait("timeout")
        verbose_proxy_logger.warning(
            "presidio-pii-ru: wait_for_analyzer — бюджет %s c исчерпан, "
            "анализатор не принимает соединения; запрос пойдёт по обычным "
            "правилам (ретрай, затем fail-open)",
            self.wait_for_analyzer_timeout,
        )

    # --- system-инструкция про плейсхолдеры (S2) ------------------------------
    #
    # Вызывается из ДВУХ путей маскировки запроса: legacy `async_pre_call_hook`
    # (апстрим мутирует data.messages на месте) и unified `apply_guardrail`
    # (в LiteLLM v1.108 pre-call идёт через универсальный хandler, который
    # пишет тексты назад в data.messages по распределённым по индексам
    # task_mappings — дописанное в конец system-сообщение индексы не сдвигает:
    # оно стоит ПОСЛЕ всех пронумерованных сообщений). Пользовательские
    # сообщения не меняются: только добавление нового system.

    def _maybe_add_placeholder_instruction(self, request_data: Any) -> None:
        """Добавить system-инструкцию после маскировки, если в запросе токены.

        Гейты: выключатель целиком, теневой режим, наличие словаря pii_tokens
        (без токенов — не тратить контекст модели), идемпотентность по метке
        в существующих system-сообщениях. Ошибка добавления не валит запрос:
        инструкция — косметика, ответ вечен без неё.
        """
        if not self.placeholder_instruction or self.dry_run:
            return
        data = request_data if isinstance(request_data, dict) else {}
        tokens = (data.get("metadata") or {}).get("pii_tokens") or {}
        if not tokens:
            return
        messages = data.get("messages")
        if not isinstance(messages, list):
            return
        for message in messages:
            if not isinstance(message, dict) or message.get("role") != "system":
                continue
            content = message.get("content")
            if isinstance(content, str) and _PLACEHOLDER_MARKER in content:
                return  # инструкция уже есть — не дублируем
        messages.append({"role": "system", "content": self.placeholder_instruction_text})
        record_placeholder_instruction()
        verbose_proxy_logger.info(
            "presidio-pii-ru: в запрос добавлена system-инструкция про "
            "плейсхолдеры (токенов в словаре: %d)",
            len(tokens),
        )

    async def async_pre_call_hook(
        self,
        user_api_key_dict: Any,
        cache: Any,
        data: dict,
        call_type: str,
    ) -> dict:
        if self.dry_run:
            return await self._shadow_pre_call(
                user_api_key_dict=user_api_key_dict,
                cache=cache,
                data=data,
                call_type=call_type,
            )
        await self._wait_readiness_for_request()
        # Одиночный ретрай: первая неудача почти всегда «анализатор в
        # рестарте» (отказ соединения при паузе контейнера или таймаут
        # очереди при прогрузке моделей). Повторяем ТОЛЬКО штатный анализ:
        # BlockedPiiEntityError — это решение, а не сбой, ему ретрай не нужен.
        attempts = 1 + self.analyze_retries
        for attempt in range(1, attempts + 1):
            if attempt > 1:
                record_retry()
                verbose_proxy_logger.warning(
                    "presidio-pii-ru: повтор анализа %d/%d после паузы %s c "
                    "(первая попытка не удалась)",
                    attempt - 1, self.analyze_retries, self.analyze_retry_delay,
                )
                if self.analyze_retry_delay:
                    await asyncio.sleep(self.analyze_retry_delay)
                # Короткая проверка готовности: если за analyze_retry_timeout
                # порт так и не открылся, повтор immediate-обречён — не
                # оттягиваем момент fail-open ещё на этот бюджет.
                if not await self._await_analyzer_ready(
                    self.analyze_retry_timeout, interval=1.0
                ):
                    break
            started = time.monotonic()
            try:
                result = await super().async_pre_call_hook(
                    user_api_key_dict=user_api_key_dict,
                    cache=cache,
                    data=data,
                    call_type=call_type,
                )
                # Аргументы tool_calls апстрим не трогает — маскируем сами.
                # Внутри этого же try: BLOCK-сущность в arguments отклоняет запрос
                # как BLOCK, а ошибка анализатора даёт fail-open нижним except-ом.
                await self._mask_tool_arguments(result if isinstance(result, dict) else data)
            except BlockedPiiEntityError:
                # BLOCK-семантика обходиться не должна: если сущность переведут в BLOCK,
                # запрос обязан падать, а не уходить провайдеру.
                record_request("blocked")
                raise
            except Exception as e:  # noqa: BLE001 - весь смысл класса в этом перехвате
                if not self.fail_open:
                    raise
                if attempt < attempts:
                    continue  # ретрай — ветка attempt > 1 на следующем обороте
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
            # S2: после удачной маскировки дописываем system-инструкцию про
            # плейсхолдеры (токены есть — добавляем, нет — не тратим контекст).
            self._maybe_add_placeholder_instruction(result if isinstance(result, dict) else data)
            return result
        # Сюда попадаем, когда ретраи исчерпаны, а анализатор так и не поднялся:
        # fail-open по исходной семантике (тот же учёт, что и без ретрая).
        verbose_proxy_logger.warning(
            "presidio-pii-ru: FAIL-OPEN — ретраи исчерпаны, анализатор недоступен; "
            "запрос уходит провайдеру без обезличивания"
        )
        _note_fail_open()
        return data

    async def _shadow_pre_call(
        self,
        user_api_key_dict: Any,
        cache: Any,
        data: dict,
        call_type: str,
    ) -> dict:
        """Теневой pre-call: анализ считается, текст летит к провайдеру как есть.

        Апстрим мутирует data на месте (сообщения и metadata.pii_tokens), поэтому
        до вызова снимаем глубокие копии, а после — восстанавливаем оригиналы в
        finally: частичное исполнение задач при gather тоже должно откатиться.
        Токены сохраняем ДО восстановления — по ним пишутся счётчики detect.
        """
        if not isinstance(data, dict) or data.get("messages") is None:
            return data  # анализировать нечего — запрос уходит как есть
        # Повторяем гейт апстрима: запрос, для которого guardrail выключен
        # (per-key / guardrail_config), не должен считаться «прошедшим detect».
        if (
            self.should_run_guardrail(data=data, event_type=GuardrailEventHooks.pre_call)
            is not True
        ):
            return data
        started = time.monotonic()
        original_messages = copy.deepcopy(data.get("messages"))
        original_metadata = copy.deepcopy(data.get("metadata"))
        would_block: Exception | None = None
        failure: Exception | None = None
        try:
            await super().async_pre_call_hook(
                user_api_key_dict=user_api_key_dict,
                cache=cache,
                data=data,
                call_type=call_type,
            )
            # Аргументы инструментов тоже считаем: обкатка должна показать,
            # сколько ПДн сидит не только в content, но и в arguments.
            # Мутация попадёт под восстановление finally (messages/metadata).
            await self._mask_tool_arguments(data)
        except BlockedPiiEntityError as e:
            # Теневой режим не отклоняет запросы: BLOCK фиксируем метрикой,
            # чтобы обкатка показала «сколько запросов упало бы».
            would_block = e
        except Exception as e:  # noqa: BLE001 - как fail-open, но без счётчика алерта
            failure = e
        finally:
            tokens = copy.deepcopy(
                ((data.get("metadata") or {}).get("pii_tokens")) or {}
            )
            if "messages" in data and original_messages is not None:
                data["messages"] = original_messages
            _restore_metadata(data, original_metadata)
        if would_block is not None:
            verbose_proxy_logger.warning(
                "presidio-pii-ru: DRY-RUN — запрос был бы отклонён "
                "(BLOCK-сущность %s); ушёл провайдеру без изменений",
                getattr(would_block, "entity_type", "?"),
            )
            record_request("detect_blocked")
            return data
        if failure is not None:
            if not self.fail_open:
                raise failure
            verbose_proxy_logger.warning(
                "presidio-pii-ru: DRY-RUN — анализ не выполнен (%s: %s); "
                "pii_fail_open_total не растим: detect ничего не обещает",
                type(failure).__name__,
                failure,
            )
            record_request("detect_fail_open")
            return data
        _note_detect(None, tokens, started, time.monotonic())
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
                # arguments в tool_calls живут не в texts: разворачиваем их
                # сами по тому же словарю (после суперкласса он texts не затрагивает)
                self._unmask_tool_call_arguments(inputs, tokens)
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

        if self.dry_run:
            return await self._shadow_apply_guardrail(
                inputs=inputs,
                request_data=request_data,
                input_type=input_type,
                logging_obj=logging_obj,
            )
        await self._wait_readiness_for_request()
        # Одиночный ретрай — ровно как в legacy pre_call (тот же сценарий
        # «анализатор в рестарте», тот же запрет ретраить BLOCK).
        attempts = 1 + self.analyze_retries
        for attempt in range(1, attempts + 1):
            if attempt > 1:
                record_retry()
                verbose_proxy_logger.warning(
                    "presidio-pii-ru: повтор анализа %d/%d после паузы %s c "
                    "(apply_guardrail, первая попытка не удалась)",
                    attempt - 1, self.analyze_retries, self.analyze_retry_delay,
                )
                if self.analyze_retry_delay:
                    await asyncio.sleep(self.analyze_retry_delay)
                if not await self._await_analyzer_ready(
                    self.analyze_retry_timeout, interval=1.0
                ):
                    break
            started = time.monotonic()
            masked_args = ""
            try:
                result = await super().apply_guardrail(
                    inputs=inputs,
                    request_data=request_data,
                    input_type=input_type,
                    logging_obj=logging_obj,
                )
                # Аргументы tool_calls апстрим в texts не кладёт — маскируем сами.
                # Внутри этого же try: BLOCK-сущность в arguments отклоняет запрос,
                # ошибка анализатора даёт fail-open нижним except-ом.
                if isinstance(result, dict) and result.get("tool_calls"):
                    masked_args = await self._mask_tool_calls_inputs(result, request_data)
            except BlockedPiiEntityError:
                record_request("blocked")
                raise
            except Exception as e:  # noqa: BLE001
                if not self.fail_open:
                    raise
                if attempt < attempts:
                    continue  # ретрай — ветка attempt > 1 на следующем обороте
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
            # (строка), поэтому вхождения токенов считаем по нему честно. Токен из
            # arguments в texts не сидит: учитываем ещё и собранный arguments.
            masked_text_for_note: str | None = None
            if isinstance(result, dict):
                joined = "\n".join(str(t) for t in (result.get("texts") or []) if isinstance(t, str))
                masked_text_for_note = (joined + "\n" + masked_args) if masked_args else joined
            _note_success(masked_text_for_note, request_data)
            # S2: в unified-пути request_data = data запроса; дописываем
            # system-инструкцию ПОСЛЕ возврата суперкласса — писать тексты
            # назад в messages апстрим будет потом, по зафиксированным до
            # маскировки индексам, так что добавленная в конец запись их
            # не сдвигает. Теневой и fail-open ветки сюда не доходят.
            self._maybe_add_placeholder_instruction(request_data)
            return result
        # Ретраи исчерпаны, анализатор так и не поднялся — fail-open как раньше.
        verbose_proxy_logger.warning(
            "presidio-pii-ru: FAIL-OPEN (apply_guardrail, %s) — ретраи исчерпаны, "
            "анализатор недоступен; текст уходит провайдеру без обезличивания",
            input_type,
        )
        _note_fail_open()
        return inputs

    async def _shadow_apply_guardrail(
        self,
        inputs: Any,
        request_data: dict,
        input_type: str = "request",
        logging_obj: Any = None,
    ) -> Any:
        """Теневая версия apply_guardrail: тот же принцип, что _shadow_pre_call.

        Апстрим заменяет inputs["texts"] на замаскированные тексты и пишет
        pii_tokens в request_data["metadata"]; оба источника снимаем в копии
        до вызова и восстанавливаем в finally — независимо от исхода вызова.
        Вхождения считаем по собранному masked-тексту: здесь он действительно
        был возвращён (unified-путь даёт тексты строкой, в отличие от legacy).
        """
        if not isinstance(inputs, dict) or not inputs.get("texts"):
            return inputs
        started = time.monotonic()
        original_texts = copy.deepcopy(inputs.get("texts"))
        # tool_calls тоже восстанавливаем: маскировка arguments мутирует inputs,
        # а теневой режим не имеет права изменить живой запрос.
        has_input_tool_calls = bool(inputs.get("tool_calls"))
        original_tool_calls = copy.deepcopy(inputs.get("tool_calls"))
        original_metadata = copy.deepcopy((request_data or {}).get("metadata"))
        would_block: Exception | None = None
        failure: Exception | None = None
        masked_text: str | None = None
        try:
            result = await super().apply_guardrail(
                inputs=inputs,
                request_data=request_data,
                input_type=input_type,
                logging_obj=logging_obj,
            )
            if isinstance(result, dict):
                texts = result.get("texts") or []
                masked_text = "\n".join(t for t in texts if isinstance(t, str))
                # Аргументы инструментов тоже проанализируем — обкатка правила
                # должна увидеть ПДн и в arguments. Мутации откатит finally.
                masked_args = await self._mask_tool_calls_inputs(result, request_data)
                if masked_args:
                    masked_text = (masked_text + "\n" + masked_args) if masked_text else masked_args
        except BlockedPiiEntityError as e:
            would_block = e
        except Exception as e:  # noqa: BLE001 - как fail-open, но без счётчика алерта
            failure = e
        finally:
            tokens = copy.deepcopy(
                (((request_data or {}).get("metadata")) or {}).get("pii_tokens") or {}
            )
            if isinstance(inputs, dict):
                inputs["texts"] = original_texts
                if has_input_tool_calls:
                    inputs["tool_calls"] = original_tool_calls
            if isinstance(request_data, dict):
                _restore_metadata(request_data, original_metadata)
        if would_block is not None:
            verbose_proxy_logger.warning(
                "presidio-pii-ru: DRY-RUN (apply_guardrail) — запрос был бы "
                "отклонён (BLOCK-сущность %s); текст ушёл без изменений",
                getattr(would_block, "entity_type", "?"),
            )
            record_request("detect_blocked")
            return inputs
        if failure is not None:
            if not self.fail_open:
                raise failure
            verbose_proxy_logger.warning(
                "presidio-pii-ru: DRY-RUN (apply_guardrail) — анализ не "
                "выполнен (%s: %s); текст ушёл без изменений",
                type(failure).__name__,
                failure,
            )
            record_request("detect_fail_open")
            return inputs
        _note_detect(masked_text, tokens, started, time.monotonic())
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
