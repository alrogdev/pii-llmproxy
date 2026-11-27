"""Распознаватель ФИО и адресов на дообученной модели alrosait.

Модель `alrosait/spacy_ru_core_news_lg_pii` — дообученный `ru_core_news_lg`
с двумя метками: NAME (ФИО, в т.ч. падежи и инициалы) и ADDRESS (адрес целиком).

Почему отдельным распознавателем, а не заменой модели в NLP-движке:
у этой модели нет лемматизатора, а леммы нужны контекстному усилению Presidio
(«паспорт», «тел» поднимают score нашим паттернам). Поэтому базовая
`ru_core_news_lg` остаётся движком, а эта модель добавляется как recognizer.

Спаны фильтруются на уровне анализатора (см. `dedupe_overlaps` в app.py):
одно и то же ФИО находят обе модели, и два одинаковых спана сломали бы
нумерованные токены LiteLLM.
"""

from __future__ import annotations

from typing import Any, List, Optional

import spacy
from presidio_analyzer import EntityRecognizer, RecognizerResult

_LABEL_MAP = {"NAME": "PERSON", "ADDRESS": "LOCATION"}


def _mostly_digits(value: str) -> bool:
    """ADDRESS-голова иногда накрывает последовательности цифр («стр. 12 770 708»).

    Такие спаны бесполезны как адрес и, выигрывая в дедупе, отбирают текст у
    ИНН/СНИЛС. Пропускаем, если цифр больше половины непробельных символов.
    """
    dense = [ch for ch in value if not ch.isspace()]
    if not dense:
        return False
    digits = sum(ch.isdigit() for ch in dense)
    return digits / len(dense) > 0.5
_SCORES = {"PERSON": 0.90, "LOCATION": 0.85}


class PiiNameAddressRecognizer(EntityRecognizer):
    """PERSON/LOCATION из дообученной ru-модели (NAME/ADDRESS)."""

    def __init__(
        self,
        model_path: str = "/app/models/ru_pii",
        supported_language: str = "ru",
        supported_entities: Optional[List[str]] = None,
        name: str = "PiiNameAddressRecognizer",
    ) -> None:
        # Атрибуты — до super().__init__: EntityRecognizer зовёт self.load().
        self.model_path = model_path
        self._nlp = None
        super().__init__(
            supported_entities=supported_entities or ["PERSON", "LOCATION"],
            name=name,
            supported_language=supported_language,
            context=[],
        )

    def load(self) -> None:
        if self._nlp is None:
            self._nlp = spacy.load(self.model_path)

    def analyze(
        self,
        text: str,
        entities: List[str],
        nlp_artifacts: Any = None,
    ) -> List[RecognizerResult]:
        wanted = set(entities or self.supported_entities) & set(self.supported_entities)
        if not wanted or not text.strip():
            return []

        self.load()
        results: List[RecognizerResult] = []
        for ent in self._nlp(text).ents:
            entity_type = _LABEL_MAP.get(ent.label_)
            if entity_type not in wanted:
                continue
            if entity_type == "LOCATION" and _mostly_digits(ent.text):
                continue
            results.append(
                RecognizerResult(
                    entity_type=entity_type,
                    start=ent.start_char,
                    end=ent.end_char,
                    score=_SCORES[entity_type],
                )
            )
        return results
