"""Паттерны для идентификаторов, которые ломаются о разделители и формулировки.

Закрывают пробелы, найденные матрицей тестов:
- ИНН и СНИЛС, записанные с пробелами;
- паспорт в форме «серия 4505 номер 678901»;
- городской телефон без кода страны (только при контексте — иначе слишком много ложных).

Контрольные суммы переиспользуются из presidio-ru-recognizers: невалидная КС
отбрасывается Presidio (score 0), поэтому ИНН/СНИЛС с пробелами не дают ложных.
"""

from __future__ import annotations

import re
from typing import List

from presidio_analyzer import (
    AnalysisExplanation,
    EntityRecognizer,
    Pattern,
    PatternRecognizer,
    RecognizerResult,
)
from presidio_ru_recognizers.checksums import inn10, inn12, snils


def _digits(value: str) -> str:
    return "".join(ch for ch in value if ch.isdigit())


class InnSpacedRecognizer(EntityRecognizer):
    """ИНН, записанный с пробелами: `770 708 3893`, `5001 0073 2259`, `1 770 708 3893`.

    Свой `analyze`, а не PatternRecognizer: `finditer` не пересекается, и жадный
    шаблон, начинающийся с чужой цифры перед ИНН («Заказ №1 770 708 3893»),
    съедал весь текст — валидный ИНН не проверялся вовсе. Здесь на каждый блок
    «цифры через пробел» перебираются окна групп, и КС проверяется для каждого.
    """

    _RUN = re.compile(r"(?<!\d)\d{2,4}(?:[ ]\d{2,4})+(?!\d)")
    _GROUP = re.compile(r"\d{2,4}")

    def __init__(self) -> None:
        super().__init__(
            supported_entities=["INN_RU"],
            name="InnSpacedRecognizer",
            supported_language="ru",
            context=["инн", "налогоплательщик"],
        )

    def analyze(self, text, entities, nlp_artifacts=None):
        if entities and "INN_RU" not in entities:
            return []
        results = []
        for run in self._RUN.finditer(text):
            groups = [
                (run.start() + g.start(), run.start() + g.end(), g.group())
                for g in self._GROUP.finditer(run.group())
            ]
            # Собираем ВСЕ валидные окна: в одном блоке цифр может быть два ИНН
            # (`770 708 3893 5001 0073 2259`), и «только самый длинный» терял второй.
            windows = []
            for i in range(len(groups)):
                for j in range(i + 1, len(groups) + 1):
                    digits = "".join(g[2] for g in groups[i:j])
                    if len(digits) not in (10, 12):
                        continue
                    valid = inn10(digits) if len(digits) == 10 else inn12(digits)
                    if valid:
                        windows.append((groups[i][0], groups[j - 1][1]))
            # Пересекающиеся окна сводим к самому длинному, непересекающиеся — отдельно.
            windows.sort(key=lambda w: (-(w[1] - w[0]), w[0]))
            kept = []
            for start, end in windows:
                if any(start < k_end and k_start < end for k_start, k_end in kept):
                    continue
                kept.append((start, end))
            for start, end in sorted(kept):
                results.append(
                    RecognizerResult(
                        entity_type="INN_RU",
                        start=start,
                        end=end,
                        score=0.85,
                        analysis_explanation=AnalysisExplanation(
                            recognizer=self.name,
                            original_score=0.85,
                            pattern_name="INN with spaces",
                            pattern=self._RUN.pattern,
                            validation_result=True,
                        ),
                    )
                )
        return results


class SnilsSpacedRecognizer(PatternRecognizer):
    """СНИЛС с пробелами: `112 233 445 95`."""

    PATTERNS = [
        Pattern(name="SNILS spaced", regex=r"(?<!\d)\d{3} \d{3} \d{3} \d{2}(?!\d)", score=0.5),
    ]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="SNILS",
            name="SnilsSpacedRecognizer",
            patterns=list(self.PATTERNS),
            context=["снилс", "пенсионн"],
            supported_language="ru",
        )

    def validate_result(self, pattern_text: str) -> bool:
        return snils(pattern_text)


class PassportPairRecognizer(PatternRecognizer):
    """Паспорт в форме «серия 4505 номер 678901».

    Возвращает спан только из цифр (серия..номер), не задевая слова «серия/номер»:
    иначе модель получает токен вместо осмысленной фразы.
    """

    _REGEX = re.compile(
        r"(?:серия|серии)\s*(\d{4})\s*(?:,|;)?\s*(?:номер|№|N|no\.?)\s*(\d{6})",
        re.IGNORECASE,
    )

    PATTERNS = [Pattern(name="passport series+number", regex=_REGEX.pattern, score=0.5)]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="PASSPORT_RF",
            name="PassportPairRecognizer",
            patterns=list(self.PATTERNS),
            context=["паспорт", "серия", "номер"],
            supported_language="ru",
        )

    def analyze(self, text: str, entities: List[str], nlp_artifacts=None) -> List[RecognizerResult]:
        if entities and self.supported_entities[0] not in entities:
            return []
        results: List[RecognizerResult] = []
        for match in self._REGEX.finditer(text):
            results.append(
                RecognizerResult(
                    entity_type=self.supported_entities[0],
                    start=match.start(1),
                    end=match.end(2),
                    score=0.75,
                    # Presidio зовёт analysis_explanation.set_supportive_context_word();
                    # без объяснения воркер падает с 500.
                    analysis_explanation=AnalysisExplanation(
                        recognizer=self.name,
                        original_score=0.75,
                        pattern_name="passport series+number",
                        pattern=self._REGEX.pattern,
                        validation_result=True,
                    ),
                )
            )
        return results


class KppRecognizer(EntityRecognizer):
    """КПП (код причины постановки на учёт) — 9 символов рядом со словом «КПП».

    Формат: 4 цифры (код налогового органа) + 2 символа причины (цифры; у
    иностранных организаций — заглавные латинские/кириллические) + 3 цифры
    порядкового номера: `770701001`, `773601001`, `504100001`, `7707AB001`.
    Разделитель разрядов (`7707 01001`, `7707-01001`) покрывается спаном
    целиком; буквенные причины со разделителем не встречаются — не требуем.

    Спан отдаётся ТОЛЬКО при слове «КПП» в пределах 30 символов до значения:
    без контекста 9-значная строка — почти всегда не КПП (заказ, артикул,
    штамп), и слепой паттерн повторял бы ту же ошибку пере-маскировки, что
    была со счётом до структурной проверки. Своего `analyze`, а не
    PatternRecognizer с context=[...]: штатный LemmaContextAwareEnhancer
    умеет только ПОДНИМАТЬ score при найденном контексте, но не гасить
    результат без него.
    """

    _CONTEXT_RADIUS = 30
    _CTX = re.compile(r"(?iu)(?<![а-яёa-z])кпп(?![а-яёa-z])")
    # Границы значения строгие по буквам и цифрам: 10-значный ИНН, 11-значный
    # СНИЛС, 13-значный ОГРН и телефоны при таком соседстве совпасть не могут
    # (9 символов ровно).
    _VALUE = re.compile(
        r"(?<![0-9A-Za-zА-ЯЁа-яё])"
        r"\d{4}(?:[\dA-ZА-ЯЁ]{2}\d{3}|[ -]\d{5})"
        r"(?![0-9A-Za-zА-ЯЁа-яё])"
    )

    def __init__(self) -> None:
        super().__init__(
            supported_entities=["KPP"],
            name="KppRecognizer",
            supported_language="ru",
        )

    def analyze(self, text, entities, nlp_artifacts=None):
        if entities and "KPP" not in entities:
            return []
        results = []
        for match in self._VALUE.finditer(text):
            window_start = max(0, match.start() - self._CONTEXT_RADIUS)
            before = text[window_start : match.start()]
            if not self._CTX.search(before):
                continue
            results.append(
                RecognizerResult(
                    entity_type="KPP",
                    start=match.start(),
                    end=match.end(),
                    score=0.85,
                    # Presidio зовёт analysis_explanation.set_supportive_context_word();
                    # без объяснения воркер падает с 500.
                    analysis_explanation=AnalysisExplanation(
                        recognizer=self.name,
                        original_score=0.85,
                        pattern_name="KPP with context",
                        pattern=self._VALUE.pattern,
                        validation_result=True,
                    ),
                )
            )
        return results


class CityPhoneRecognizer(PatternRecognizer):
    """Городской телефон без +7/8: `495 500-55-50`, `(495) 500-55-50`.

    score намеренно низкий (0.2): без контекста («тел», «телефон», «моб»)
    Presidio не поднимет его выше порога LiteLLM (0.4), и число не маскируется.
    """

    PATTERNS = [
        Pattern(
            name="city phone",
            regex=r"(?<![\d+])(?:\(\d{3,4}\)|\d{3,4})[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}(?!\d)",
            score=0.2,
        ),
    ]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="PHONE_RF",
            name="CityPhoneRecognizer",
            patterns=list(self.PATTERNS),
            context=["тел", "телефон", "моб", "phone", "звон", "номер телефона",
                 "факс", "контакт", "whatsapp", "call", "доб"],
            supported_language="ru",
        )


def get_extra_recognizers() -> list:
    return [
        InnSpacedRecognizer(),
        SnilsSpacedRecognizer(),
        PassportPairRecognizer(),
        KppRecognizer(),
        CityPhoneRecognizer(),
    ]
