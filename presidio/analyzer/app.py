"""REST API server for analyzer."""

import json
import logging
import os
import re
from logging.config import fileConfig
from pathlib import Path
from typing import Tuple

from flask import Flask, Response, jsonify, request
from presidio_analyzer import (
    AnalyzerEngine,
    AnalyzerEngineProvider,
    AnalyzerRequest,
    BatchAnalyzerEngine,
    RecognizerRegistry,
)
from werkzeug.exceptions import HTTPException

DEFAULT_PORT = "3000"
DEFAULT_BATCH_SIZE = "500"
DEFAULT_N_PROCESS = "1"

# --- профили детекции -------------------------------------------------------
# `profile` в теле /analyze выбирает набор распознавателей на этот запрос:
#   fast     — только паттерны и контрольные суммы; NER-модели не вызываются.
#   balanced — паттерны всегда; NER только если паттерны ничего не нашли
#              или текст похож на свободный (_looks_like_free_text).
#   max      — текущее поведение: все распознаватели всегда (прод-дефолт).
# Дефолт запроса без profile — ANALYZER_DEFAULT_PROFILE (по умолчанию max).
_DETECTION_PROFILES = ("fast", "balanced", "max")
_DEFAULT_DETECTION_PROFILE = os.environ.get(
    "ANALYZER_DEFAULT_PROFILE", "max"
).strip().lower()
if _DEFAULT_DETECTION_PROFILE not in _DETECTION_PROFILES:
    _DEFAULT_DETECTION_PROFILE = "max"
_NER_RECOGNIZER_CLASSES = (
    "SpacyRecognizer",           # ru_core_news_lg — основной NLP-движок
    "LatinSpacyRecognizer",      # en-модель для латинских имён/адресов
    "PiiNameAddressRecognizer",  # alrosait/spacy_ru_core_news_lg_pii
)
# Deployment-режим «только fast»: ANALYZER_PROFILE=fast — сервис стартует
# без NLP-движка и NER-распознавателей (минимум RAM); запросы с профилем
# balanced/max обслуживаются профилем fast (фактический профиль — в заголовке
# ответа X-Detection-Profile).
_DEPLOYMENT_MODE = os.environ.get("ANALYZER_PROFILE", "").strip().lower()

_FREE_WORD = re.compile(r"[А-ЯЁA-Z][а-яёa-z]{2,}")


def _looks_like_free_text(text: str) -> bool:
    """Похож ли текст на свободный: капитализированное слово без цифр рядом.

    Гейт NER в профиле balanced вместе с условием «паттерны ничего не нашли»:
    если рядом с капитализированным словом есть цифры, слово с высокой
    вероятностью относится к структурному значению (ИНН, счёт, дата), которое
    паттерны уже покрывают. Окно ±12 символов — эмпирический компромисс:
    уже — много телефонов рядом с ФИО, шире — лишние NER-вызовы.
    """
    for match in _FREE_WORD.finditer(text):
        window = text[max(0, match.start() - 12): match.end() + 12]
        if not any(ch.isdigit() for ch in window):
            return True
    return False


class _NoNlpEngine:
    """Заглушка NLP-движка для профилей без NER.

    Presidio вызывает process_text на каждый analyze; у паттернов
    nlp_artifacts не нужен (контекстное усиление по леммам без него
    просто не выполняется). Заглушка экономит RAM и NER-проход.
    """

    def is_loaded(self, language=None) -> bool:
        return True

    def load(self) -> None:
        pass

    def get_supported_languages(self):
        return ["ru"]

    def get_supported_entities(self, language=None):
        return []

    def process_text(self, text, language):
        return None


def _make_silent_enhancer():
    """Контекстный усилитель, который молчит при nlp_artifacts=None.

    Штатный LemmaContextAwareEnhancer на каждый такой analyze пишет
    WARNING «NLP artifacts were not provided»; для паттерн-профиля это
    не событие, а норма — глушим.
    """
    from presidio_analyzer.context_aware_enhancers import LemmaContextAwareEnhancer

    class _SilentContextEnhancer(LemmaContextAwareEnhancer):
        def enhance_all_with_context(self, results, nlp_artifacts):
            if nlp_artifacts is None:
                return results
            return super().enhance_all_with_context(results, nlp_artifacts)

    return _SilentContextEnhancer()


LOGGING_CONF_FILE = "logging.ini"

WELCOME_MESSAGE = "Presidio Analyzer (pii-llmproxy, profiles fast/balanced/max)"

_UNI_TO_ASCII = {
    # '|' ломает NER на markdown-таблицах
    0x7C: ' ',
    # дефисоподобные -> '-'
    0x2010: '-', 0x2011: '-', 0x2012: '-', 0x2013: '-',
    0x2014: '-', 0x2015: '-', 0x2212: '-', 0xFE63: '-',
    # прочие пробелы -> ' '
    0x00A0: ' ', 0x2007: ' ', 0x2009: ' ', 0x202F: ' ',
    0x205F: ' ', 0x3000: ' ',
    # zero-width -> ' ' (просто удалить нельзя: сместятся индексы)
    0x200B: ' ', 0x200C: ' ', 0x200D: ' ', 0xFEFF: ' ',
    0x2060: ' ',
}


class Server:
    """HTTP Server for calling Presidio Analyzer."""

    def __init__(self):
        fileConfig(Path(Path(__file__).parent, LOGGING_CONF_FILE))
        self.logger = logging.getLogger("presidio-analyzer")
        self.logger.setLevel(os.environ.get("LOG_LEVEL", self.logger.level))
        self.app = Flask(__name__)

        analyzer_conf_file = os.environ.get("ANALYZER_CONF_FILE")
        nlp_engine_conf_file = os.environ.get("NLP_CONF_FILE")
        recognizer_registry_conf_file = os.environ.get("RECOGNIZER_REGISTRY_CONF_FILE")

        self.logger.info("Starting analyzer engine")
        if _DEPLOYMENT_MODE == "fast":
            self.engine = self._build_pattern_engine_from_conf(analyzer_conf_file)
        else:
            self.engine = AnalyzerEngineProvider(
                analyzer_engine_conf_file=analyzer_conf_file,
                nlp_engine_conf_file=nlp_engine_conf_file,
                recognizer_registry_conf_file=recognizer_registry_conf_file,
            ).create_engine()

            from presidio_ru_recognizers import register_all_ru_recognizers
            register_all_ru_recognizers(self.engine.registry)
            try:
                self.engine.registry.remove_recognizer("BankAccountRfRecognizer")
            except Exception:
                self.logger.warning("BankAccountRfRecognizer не отключён")
            from bank_account_gate import BankAccountGateRecognizer
            self.engine.registry.add_recognizer(BankAccountGateRecognizer())
            from extra_recognizers import get_extra_recognizers
            for _extra in get_extra_recognizers():
                self.engine.registry.add_recognizer(_extra)
            from latin_ner import LatinSpacyRecognizer
            self.engine.registry.add_recognizer(LatinSpacyRecognizer())
            from ru_pii_ner import PiiNameAddressRecognizer
            self.engine.registry.add_recognizer(PiiNameAddressRecognizer())
            from secrets_recognizers import get_secret_recognizers
            for _secret in get_secret_recognizers():
                self.engine.registry.add_recognizer(_secret)
            from encoded_blob import get_blob_recognizers
            for _blob_recognizer in get_blob_recognizers():
                self.engine.registry.add_recognizer(_blob_recognizer)
        # Паттерн-движок для профилей fast/balanced — тот же набор
        # распознавателей, но без NER-классов и вообще без NLP-движка.
        # В fast-only режиме он и есть основной движок. Инстансы
        # распознавателей шарятся с полным движком: они read-only
        # (регексы), память на второй экземпляр не тратится.
        if _DEPLOYMENT_MODE == "fast":
            self.fast_engine = self.engine
        else:
            self.fast_engine = self._build_pattern_engine(self.engine)
        self.batch_engine = BatchAnalyzerEngine(self.engine)
        self.logger.info(
            "Analyzer ready (deployment_mode=%s, default_profile=%s, "
            "recognizers=%d, pattern_recognizers=%d)",
            _DEPLOYMENT_MODE or "full",
            _DEFAULT_DETECTION_PROFILE,
            len(self.engine.registry.recognizers),
            len(self.fast_engine.registry.recognizers),
        )

        @self.app.route("/health")
        def health() -> str:
            """Return basic health probe result."""
            return "Presidio Analyzer service is up"

        @self.app.route("/analyze", methods=["POST"])
        def analyze() -> Tuple[str, int]:
            """Execute the analyzer function."""
            # Parse the request params
            try:
                req_data = AnalyzerRequest(request.get_json())
                if not req_data.text:
                    raise Exception("No text provided")

                batch_request = isinstance(req_data.text, list)
                # '|' ломает NER на markdown-таблицах; типографские дефисы
                # (U+2010-2015, минус, FE63), небазовые пробелы и zero-width
                # не совпадают с шаблонами телефонов/ИНН. Меняем по таблице
                # 1:1 через t.translate: длина сохраняется, поэтому смещения
                # остаются валидными для оригинального текста (LiteLLM режет
                # по ним), а raw_text уходит в clamp_to_cells как есть.
                _raw_text = req_data.text if batch_request else [req_data.text]
                batch = [
                    t.translate(_UNI_TO_ASCII) if isinstance(t, str) else t
                    for t in _raw_text
                ]

                if not req_data.language:
                    raise Exception("No language provided")

                # Профиль этого запроса: поле profile в теле, иначе дефолт.
                _body = request.get_json() or {}
                profile = str(_body.get("profile") or _DEFAULT_DETECTION_PROFILE)
                profile = profile.strip().lower()
                if profile not in _DETECTION_PROFILES:
                    return jsonify(error=(
                        f"Unknown detection profile {profile!r}; "
                        f"expected one of {list(_DETECTION_PROFILES)}"
                    )), 400
                if _DEPLOYMENT_MODE == "fast" and profile != "fast":
                    self.logger.warning(
                        "Профиль %s недоступен в fast-only режиме; отдаю fast",
                        profile,
                    )
                    profile = "fast"

                # Make sure the language is supported by the engine.
                self.engine.get_supported_entities(req_data.language)

                from dedupe import clamp_to_cells, dedupe_overlaps
                from encoded_blob import BlobBudget, find_blob_spans
                _entities = req_data.entities or []
                # Декодирование блоба — это full NER-проход по раскодированному
                # тексту, поэтому гоняем его только когда ENCODED_BLOB вообще
                # запрошен: поведение совпадает с остальными типами (секция
                # pii_entities_config шлюза решает, искать или нет).
                _blob_budget = (
                    BlobBudget()
                    if ("ENCODED_BLOB" in _entities or not _entities) else None
                )

                _analyze_kw = dict(
                    language=req_data.language,
                    entities=req_data.entities,
                    correlation_id=req_data.correlation_id,
                    score_threshold=req_data.score_threshold,
                    return_decision_process=req_data.return_decision_process,
                    allow_list=req_data.allow_list,
                    allow_list_match=req_data.allow_list_match,
                    regex_flags=req_data.regex_flags,
                )

                if profile == "max":
                    iterator = self.batch_engine.analyze_iterator(
                        texts=batch,
                        batch_size=min(
                            len(batch),
                            int(os.environ.get("BATCH_SIZE", DEFAULT_BATCH_SIZE))
                        ),
                        ad_hoc_recognizers=req_data.ad_hoc_recognizers,
                        context=req_data.context,
                        n_process=min(
                            len(batch),
                            int(os.environ.get("N_PROCESS", DEFAULT_N_PROCESS))
                        ),
                        **_analyze_kw,
                    )
                    results = []
                    _ner_invoked = True
                    for _pos, recognizer_result_list in enumerate(iterator):
                        _exclude_attributes_from_dto(recognizer_result_list)
                        _cell_text = _raw_text[_pos] if _pos < len(_raw_text) else ''
                        _blob_spans = (
                            find_blob_spans(
                                _cell_text, self.engine, req_data.language,
                                req_data.entities, _blob_budget,
                            )
                            if _blob_budget is not None else []
                        )
                        results.append(
                            dedupe_overlaps(
                                clamp_to_cells(
                                    list(recognizer_result_list) + _blob_spans,
                                    _cell_text,
                                ),
                                _cell_text,
                            )
                        )
                else:
                    # fast/balanced: паттерны из движка без NLP; NER — только
                    # по гейту (balanced) и никогда (fast).
                    results = []
                    _ner_invoked = False
                    for _pos, _t in enumerate(batch):
                        _cell_text = _raw_text[_pos] if _pos < len(_raw_text) else ''
                        pattern_hits = list(self.fast_engine.analyze(
                            text=_t,
                            ad_hoc_recognizers=req_data.ad_hoc_recognizers,
                            context=req_data.context,
                            **_analyze_kw,
                        ))
                        run_ner = (
                            profile == "balanced"
                            and (not pattern_hits or _looks_like_free_text(_t))
                        )
                        spans = pattern_hits
                        if run_ner:
                            _ner_invoked = True
                            full_hits = list(self.engine.analyze(
                                text=_t,
                                ad_hoc_recognizers=req_data.ad_hoc_recognizers,
                                context=req_data.context,
                                **_analyze_kw,
                            ))
                            _exclude_attributes_from_dto(full_hits)
                            # Полный движок тоже содержит паттерны (уже с
                            # контекстным усилением) — дубли снимет dedupe.
                            spans = pattern_hits + full_hits
                        _blob_spans = []
                        if _blob_budget is not None and run_ner:
                            _blob_spans = find_blob_spans(
                                _cell_text, self.engine, req_data.language,
                                req_data.entities, _blob_budget,
                            )
                        results.append(
                            dedupe_overlaps(
                                clamp_to_cells(spans + _blob_spans, _cell_text),
                                _cell_text,
                            )
                        )

                return Response(
                    json.dumps(
                        results if batch_request else results[0],
                        default=lambda o: o.to_dict(),
                        sort_keys=True,
                    ),
                    content_type="application/json",
                    headers={
                        "X-Detection-Profile": profile,
                        "X-Ner-Invoked": "1" if _ner_invoked else "0",
                    },
                )
            except TypeError as te:
                error_msg = (
                    f"Failed to parse /analyze request "
                    f"for AnalyzerEngine.analyze(). {te.args[0]}"
                )
                self.logger.error(error_msg)
                return jsonify(error=error_msg), 400

            except Exception as e:
                self.logger.error(
                    f"A fatal error occurred during execution of "
                    f"AnalyzerEngine.analyze(). {e}"
                )
                return jsonify(error=e.args[0]), 500

        @self.app.route("/recognizers", methods=["GET"])
        def recognizers() -> Tuple[str, int]:
            """Return a list of supported recognizers."""
            language = request.args.get("language")
            try:
                recognizers_list = self.engine.get_recognizers(language)
                names = [o.name for o in recognizers_list]
                return jsonify(names), 200
            except Exception as e:
                self.logger.error(
                    f"A fatal error occurred during execution of "
                    f"AnalyzerEngine.get_recognizers(). {e}"
                )
                return jsonify(error=e.args[0]), 500

        @self.app.route("/supportedentities", methods=["GET"])
        def supported_entities() -> Tuple[str, int]:
            """Return a list of supported entities."""
            language = request.args.get("language")
            try:
                entities_list = self.engine.get_supported_entities(language)
                return jsonify(entities_list), 200
            except Exception as e:
                self.logger.error(
                    f"A fatal error occurred during execution of "
                    f"AnalyzerEngine.supported_entities(). {e}"
                )
                return jsonify(error=e.args[0]), 500

        @self.app.errorhandler(HTTPException)
        def http_exception(e):
            return jsonify(error=e.description), e.code

    def _build_pattern_engine(self, full_engine: AnalyzerEngine) -> AnalyzerEngine:
        """AnalyzerEngine только с паттерн-распознавателями (без NER)."""
        pattern_recognizers = [
            r for r in full_engine.registry.recognizers
            if type(r).__name__ not in _NER_RECOGNIZER_CLASSES
        ]
        registry = RecognizerRegistry(
            recognizers=pattern_recognizers,
            global_regex_flags=full_engine.registry.global_regex_flags,
        )
        registry.supported_languages = list(full_engine.supported_languages)
        return AnalyzerEngine(
            registry=registry,
            nlp_engine=_NoNlpEngine(),
            supported_languages=list(full_engine.supported_languages),
            default_score_threshold=full_engine.default_score_threshold,
            context_aware_enhancer=_make_silent_enhancer(),
        )

    def _build_pattern_engine_from_conf(self, analyzer_conf_file) -> AnalyzerEngine:
        """Движок fast-only режима (ANALYZER_PROFILE=fast).

        Конфиг анализатора переиспользуется из analyzer.yaml с вырезанной
        NLP-конфигурацией (модели вообще не загружаются в память) и без
        SpacyRecognizer в реестре. Для PERSON/LOCATION регистрируются
        пустые заглушки: без них запрос с entities=["PERSON"] падает
        ValueError «No matching recognizers» (как ENCODED_BLOB без
        EncodedBlobRecognizer). Инстансы NER-классов (ФИО/адреса, латиница)
        и context-модели здесь не создаются вовсе.
        """
        import yaml
        from presidio_analyzer import EntityRecognizer
        from presidio_analyzer.recognizer_registry import RecognizerRegistryProvider

        conf_path = analyzer_conf_file or "/app/analyzer.yaml"
        with open(conf_path, encoding="utf-8") as f:
            conf = yaml.safe_load(f)
        conf.pop("nlp_configuration", None)
        registry_conf = conf.get("recognizer_registry") or {}
        registry_conf["recognizers"] = [
            rec for rec in (registry_conf.get("recognizers") or [])
            if rec.get("name") != "SpacyRecognizer"
        ]
        registry = RecognizerRegistryProvider(
            registry_configuration=registry_conf
        ).create_recognizer_registry()
        from encoded_blob import get_blob_recognizers
        for _blob_recognizer in get_blob_recognizers():
            registry.add_recognizer(_blob_recognizer)

        class _StubRecognizer(EntityRecognizer):
            """Пустая заглушка сущности: тип существует, результатов нет."""

            def __init__(self, entity: str) -> None:
                super().__init__(
                    supported_entities=[entity],
                    supported_language="ru",
                    name=f"Stub{entity}Recognizer",
                )

            def load(self) -> None:
                pass

            def analyze(self, text, entities, nlp_artifacts=None):
                return []

        for _entity in ("PERSON", "LOCATION"):
            registry.add_recognizer(_StubRecognizer(_entity))
        engine = AnalyzerEngine(
            registry=registry,
            nlp_engine=_NoNlpEngine(),
            supported_languages=["ru"],
            default_score_threshold=conf.get("default_score_threshold", 0),
            context_aware_enhancer=_make_silent_enhancer(),
        )
        from presidio_ru_recognizers import register_all_ru_recognizers
        register_all_ru_recognizers(engine.registry)
        try:
            engine.registry.remove_recognizer("BankAccountRfRecognizer")
        except Exception:
            self.logger.warning("BankAccountRfRecognizer не отключён")
        from bank_account_gate import BankAccountGateRecognizer
        engine.registry.add_recognizer(BankAccountGateRecognizer())
        from extra_recognizers import get_extra_recognizers
        for _extra in get_extra_recognizers():
            engine.registry.add_recognizer(_extra)
        from secrets_recognizers import get_secret_recognizers
        for _secret in get_secret_recognizers():
            engine.registry.add_recognizer(_secret)
        return engine


def _exclude_attributes_from_dto(recognizer_result_list):
    excluded_attributes = [
        "recognition_metadata",
    ]
    for result in recognizer_result_list:
        for attr in excluded_attributes:
            if hasattr(result, attr):
                delattr(result, attr)


def create_app():  # noqa: D103
    server = Server()
    return server.app


if __name__ == "__main__":
    app = create_app()
    port = int(os.environ.get("PORT", DEFAULT_PORT))
    app.run(host="0.0.0.0", port=port)
