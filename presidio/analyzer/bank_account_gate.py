"""Расчётный счёт РФ: проверка структуры вместо порога по score.

Зачем: пакетный `BankAccountRfRecognizer` даёт всем 20-значным числам score 0.30,
поэтому при действующем пороге `BANK_ACCOUNT_RF: 0.3` маскируется любой длинный
номер (заказы, артикулы, внутренние ID). Поднимать порог нельзя — тогда счёт,
записанный без слова «счёт» рядом (реквизиты таблицей, письмо, «р/с»), уходит
провайдеру открытым.

Решение: маскировать 20-значные номера, проверяя структуру счёта:
  разряды 1–5  — балансовый счёт (5 цифр),
  разряды 6–8  — код валюты ISO-4217.

Чтобы не терять счёт в редкой валюте, добавлено «спасение контекстом»: если рядом
(±40 символов) стоит «счёт»/«р/с»/«расчётный» — номер маскируется независимо от
кода валюты. Счёт с разделителями (пробелы/дефисы по разрядам) тоже поддержан.

Пакетный распознаватель отключается при регистрации (см. register_ru.py).
"""

from __future__ import annotations

import re
from typing import Any, List

from presidio_analyzer import AnalysisExplanation, EntityRecognizer, RecognizerResult

# 20 цифр с необязательными одиночными разделителями: сплошняком или по разрядам.
_RUN = re.compile(r"(?<!\d)(?:\d[ \-]?){19}\d(?!\d)")

# Балансовые счета (первые 3 цифры) по Плану счетов.
_BALANCE_RANGES = (
    (102, 109),
    (202, 209),
    (301, 329),
    (401, 409),
    (410, 426),
    (427, 440),
    (441, 459),
    (460, 473),
    (474, 479),
    (501, 526),
    (601, 614),
    (701, 708),
    (801, 810),
)

# Числовые коды ISO-4217 (плюс устаревший 810 = RUB). Если кода нет в наборе,
# решает контекст — см. _has_context.
_CURRENCIES = {
    8, 12, 32, 36, 44, 48, 50, 51, 52, 60, 64, 68, 72, 84, 90, 96, 104, 108,
    116, 124, 132, 136, 144, 152, 156, 170, 174, 188, 191, 192, 203, 208, 214,
    222, 230, 232, 238, 242, 262, 270, 292, 320, 324, 328, 332, 340, 344, 348,
    352, 356, 360, 364, 368, 376, 388, 392, 398, 400, 404, 408, 410, 414, 417,
    418, 422, 426, 430, 434, 446, 454, 458, 462, 480, 484, 496, 498, 504, 512,
    516, 524, 532, 533, 548, 554, 558, 566, 578, 586, 590, 598, 600, 604, 608,
    634, 643, 646, 654, 682, 690, 694, 702, 704, 706, 710, 728, 748, 752, 756,
    760, 764, 776, 780, 784, 788, 800, 807, 810, 818, 826, 834, 840, 858, 860,
    882, 886, 901, 925, 926, 928, 929, 930, 931, 932, 933, 934, 936, 938, 940,
    941, 943, 944, 946, 947, 948, 949, 950, 951, 952, 953, 955, 956, 957, 958,
    959, 960, 961, 962, 963, 964, 965, 967, 968, 969, 970, 971, 972, 973, 975,
    976, 977, 978, 979, 980, 981, 984, 985, 986, 990, 994, 997, 999,
}

_CONTEXT_WORDS = ("счёт", "счет", "р/с", "расч", "корр", "account")


def _balance_ok(digits: str) -> bool:
    balance = int(digits[:3])
    return any(low <= balance <= high for low, high in _BALANCE_RANGES)


def _currency_ok(digits: str) -> bool:
    return int(digits[5:8]) in _CURRENCIES


def _has_context(text: str, start: int, end: int) -> bool:
    window = text[max(0, start - 40): end + 40].lower()
    return any(word in window for word in _CONTEXT_WORDS)


class BankAccountGateRecognizer(EntityRecognizer):
    """20-значный номер, проходящий проверку структуры счёта."""

    def __init__(self) -> None:
        super().__init__(
            supported_entities=["BANK_ACCOUNT_RF"],
            name="BankAccountGateRecognizer",
            supported_language="ru",
            context=list(_CONTEXT_WORDS),
        )

    def analyze(self, text: str, entities: List[str], nlp_artifacts: Any = None) -> List[RecognizerResult]:
        if entities and "BANK_ACCOUNT_RF" not in entities:
            return []

        results: List[RecognizerResult] = []
        for match in _RUN.finditer(text):
            digits = "".join(ch for ch in match.group() if ch.isdigit())
            if len(digits) != 20 or not _balance_ok(digits):
                continue
            if not _currency_ok(digits) and not _has_context(text, match.start(), match.end()):
                continue
            results.append(
                RecognizerResult(
                    entity_type="BANK_ACCOUNT_RF",
                    start=match.start(),
                    end=match.end(),
                    # 0.6 — выше общего порога 0.4: маскировка не зависит от
                    # значения BANK_ACCOUNT_RF в конфиге.
                    score=0.6,
                    analysis_explanation=AnalysisExplanation(
                        recognizer=self.name,
                        original_score=0.6,
                        pattern_name="RU account structure",
                        pattern=_RUN.pattern,
                        validation_result=True,
                    ),
                )
            )
        return results
