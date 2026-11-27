"""Распознаватель латинских имён и адресов для ru-запросов.

Зачем: Presidio использует одну NER-модель на язык запроса, а LiteLLM всегда
присылает `language: ru`. `ru_core_news_lg` латиницу не размечает, поэтому
`Ivanov Petr` не находился. Официальная рекомендация Presidio на такой случай —
обернуть вторую модель в отдельный recognizer.

Как работает: recognizer объявлен для языка `ru` (значит участвует в наших
запросах), но внутри запускает en-модель ТОЛЬКО на латинских фрагментах —
на кириллице en-модель ошибочно отдаёт ORG, поэтому гейт по скрипту обязателен.
"""

from __future__ import annotations

import re
from typing import Any, List, Optional

import spacy
from presidio_analyzer import EntityRecognizer, RecognizerResult

# Непрерывный латинский фрагмент (слова, апострофы, дефисы, точки инициалов).
_LATIN_SEGMENT = re.compile(r"[A-Za-z][A-Za-z'’\-\.]*(?:[ .,]+[A-Za-z][A-Za-z'’\-\.]*)*")

_LABEL_MAP = {
    "PERSON": "PERSON",
    "PER": "PERSON",
    "LOC": "LOCATION",
    "GPE": "LOCATION",
    "FAC": "LOCATION",
    "LOCATION": "LOCATION",
}

_SCORES = {"PERSON": 0.85, "LOCATION": 0.80}

_TERMS_PATH = "/app/tech_terms.txt"
_TERMS: set[str] | None = None


def _tech_terms() -> set[str]:
    """Технические термины и бренды: en-модель ошибочно считает их именами."""
    global _TERMS
    if _TERMS is None:
        try:
            with open(_TERMS_PATH, encoding="utf-8") as fh:
                _TERMS = {
                    line.strip().lower()
                    for line in fh
                    if line.strip() and not line.startswith("#")
                }
        except FileNotFoundError:
            _TERMS = set()
    return _TERMS


_UPPER = re.compile(r"[A-ZА-ЯЁ]")
_EMAIL_HINT = re.compile(r"(?i)\.(com|ru|org|net|io|dev|local|corp)$")


def _is_email_context(text: str, start: int, end: int) -> bool:
    """Фрагмент — часть адреса почты/домена (не имя)."""
    before = text[start - 1] if start > 0 else ""
    after = text[end] if end < len(text) else ""
    if before in ("@", ".") or after in ("@",):
        return True
    return bool(_EMAIL_HINT.search(text[start:end]))


class LatinSpacyRecognizer(EntityRecognizer):
    """PERSON/LOCATION из en-модели на латинских фрагментах текста."""

    def __init__(
        self,
        model_name: str = "en_core_web_lg",
        supported_language: str = "ru",
        supported_entities: Optional[List[str]] = None,
        name: str = "LatinSpacyRecognizer",
    ) -> None:
        # Атрибуты выставляем ДО super().__init__: EntityRecognizer.__init__
        # в конце вызывает self.load(), иначе получим AttributeError на _nlp.
        self.model_name = model_name
        self._nlp = None
        super().__init__(
            supported_entities=supported_entities or ["PERSON", "LOCATION"],
            name=name,
            supported_language=supported_language,
            context=[],
        )

    def load(self) -> None:
        if self._nlp is None:
            self._nlp = spacy.load(self.model_name)

    def analyze(
        self,
        text: str,
        entities: List[str],
        nlp_artifacts: Any = None,
    ) -> List[RecognizerResult]:
        wanted = set(entities or self.supported_entities) & set(self.supported_entities)
        if not wanted or not text:
            return []

        self.load()
        results: List[RecognizerResult] = []
        for match in _LATIN_SEGMENT.finditer(text):
            segment = match.group(0)
            # Гейты против ложных на служебных словах и адресах почты:
            # без заглавной буквы, короче 4 символов, вплотную к '@' — не имя.
            if len(segment) < 4 or not _UPPER.search(segment):
                continue
            if _is_email_context(text, match.start(), match.end()):
                continue
            doc = self._nlp(segment)
            for ent in doc.ents:
                entity_type = _LABEL_MAP.get(ent.label_)
                if entity_type not in wanted:
                    continue
                if not _UPPER.search(ent.text):
                    continue
                if ent.text.strip().lower() in _tech_terms():
                    continue
                results.append(
                    RecognizerResult(
                        entity_type=entity_type,
                        start=match.start() + ent.start_char,
                        end=match.start() + ent.end_char,
                        score=_SCORES[entity_type],
                    )
                )
        return results
