"""Стоп-фильтр случайных строк для PERSON/LOCATION (шумовой гейт).

Модель детекции даёт ложные PERSON/LOCATION на случайных последовательностях:
обрывки base64 (`LjRhywg`), идентификаторы вида `AKIA…`, сегменты JWT. Такой
спан — не «лишняя маска», а иллюзия защиты: маскируется случайный фрагмент,
а настоящие данные рядом остаются открытыми.

Людские строки по строению сильно отличаются от случайных:
- в слове любого языка гласных обычно 25-45 % (у случайного набора из
  base64url-алфавита — 6-12 %);
- в человеческом слове редко больше половины заглавных и цифр, в случайной
  строке это норма;
- энтропия случайной строки по символам 4.5+ бит, осмысленного слова —
  до ~3.5.

Фильтр применяет три условия одновременно к спану без пробелов длиной ≥6:
доля гласных < 0.15 ИЛИ доля заглавных+цифр > 0.6 ИЛИ энтропия > 4.2.
Вызывается на этапе dedupe (после слияния пересечений): так гейт видит
финальный спан, как он уйдёт в шлюз, и не спорит с распознавателями.
"""

from __future__ import annotations

import math
from typing import Any, List

# Короткие слова не проверяем: там осмысленные имена («Пётр», «Олег», «Иван»),
# а случайных строк такой длины модель почти не ловит.
MIN_SPAN_LENGTH = 6

# Доля гласных ниже 0.15 на слове длиной 6+ — это уже не язык, а набор
# символов. Осмысленное слово любого из двух алфавитов даёт 0.25-0.5,
# случайная base64url-строка — 0.00-0.12. Зазор между 0.12 и 0.25
# достаточно широкий, чтобы порог не зависел от конкретного блоба.
VOWEL_RATIO_MIN = 0.15

# Больше 60 % заглавных и цифр в одном спане — код/ключ, а не имя (в ФИО
# заглавная максимум одна). Порог 0.6, а не 0.5: аббревиатуры и инициалы
# встречаются в спанах LOCATION, и при 0.5 начали бы отсекаться зря.
UPPER_DIGIT_RATIO_MAX = 0.6

# Энтропия Шеннона по символам: осмысленное слово редко выше 3.6
# («Санкт-Петербург» — 3.51), случайная строка base64url — 4.3-5.0.
# Порог 4.2 выбран внутри этого зазора, между двумя краями.
SHANNON_BITS_MAX = 4.2

# Гласные обоих алфавитов — на любом спане, не только кириллице.
_VOWELS = set("аеёиоуыэюяaeiouy")

# Кириллические фамилии с типичными окончаниями не проверяем вовсе: модель
# любит давать на них хвостовые спаны, а экзотической случайной строки,
# которая кончается на «-ов/-ев/-ин/-ский», на практике не встречается.
_CYR_WORD_SYMBOLS = set("абвгдеёжзийклмнопрстуфхцчшщъыьэюя-")
_CYR_SURNAMES_SUFFIXES = (
    "ов", "ова", "ев", "ева", "ёв", "ёва", "ин", "ина", "ын", "ына",
    "ский", "ская", "цкий", "цкая", "ской", "цкой",
    "их", "ых", "ич", "ко", "ук", "юк", "ун", "ец", "ий", "ой",
)


def _looks_like_cyrillic_surname(span_text: str) -> bool:
    """Целиком кириллическое слово (возможно через дефис) с фамильным хвостом."""
    lowered = span_text.lower()
    if not set(lowered) <= _CYR_WORD_SYMBOLS:
        return False
    return lowered.endswith(_CYR_SURNAMES_SUFFIXES)


def _shannon_bits(span_text: str) -> float:
    """Энтропия Шеннона по частотам символов (бит на символ)."""
    if not span_text:
        return 0.0
    freq: dict = {}
    for ch in span_text:
        freq[ch] = freq.get(ch, 0) + 1
    total = len(span_text)
    return -sum((n / total) * math.log2(n / total) for n in freq.values())


def _is_noise(span_text: str) -> bool:
    """Гейт: считать ли спан случайной строкой (имя/город как текст)."""
    if any(ch.isspace() for ch in span_text):
        # ФИО из 2-3 слов, адреса — тут нечему шуметь, спаны переехали бы.
        return False
    if _looks_like_cyrillic_surname(span_text):
        return False
    if len(span_text) < MIN_SPAN_LENGTH:
        return False

    vowels = sum(1 for ch in span_text.lower() if ch in _VOWELS)
    if vowels / len(span_text) < VOWEL_RATIO_MIN:
        return True
    upper_or_digit = sum(1 for ch in span_text if ch.isupper() or ch.isdigit())
    if upper_or_digit / len(span_text) > UPPER_DIGIT_RATIO_MAX:
        return True
    if _shannon_bits(span_text) > SHANNON_BITS_MAX:
        return True
    return False


def filter_noise_spans(results: List[Any], text: str) -> List[Any]:
    """Убрать из готовых спанов PERSON/LOCATION, похожие на случайные строки."""
    if not text:
        return results
    kept = []
    for item in results:
        if item.entity_type not in ("PERSON", "LOCATION"):
            kept.append(item)
            continue
        span_text = text[item.start:item.end]
        if _is_noise(span_text):
            continue
        kept.append(item)
    return kept
