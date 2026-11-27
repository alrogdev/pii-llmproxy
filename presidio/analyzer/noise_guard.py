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

Отдельно отсекается случай, до которого эти признаки не достают: спан
PERSON/LOCATION, целиком лежащий внутри кандидата-блоба
(`[A-Za-z0-9+/=_-]{64,}`). Массив base64-строк из чата или лога даёт куски
вроде `YvRgiwg`, где гласных как раз хватает, чтобы пройти порог, — «имя»
оставалось в ответе (15 чистых блобов подряд давали 12 ложных спанов).
Внутри блоба человекописного текста быть не может по построению: там либо
закодированные данные, либо мусор, и единственное, чему мы верим, — NER-проход
детектора по раскодированному тексту.

Регулярка блоба здесь НЕ дублируется, а импортируется: литерал живёт в
`blob_pattern.py`, рядом с детектором `encoded_blob.py`. Своя копия алфавита
разошлась бы с детектором при первой правке, и тогда гейт либо пропускал бы
блоб, либо срезал открытый текст. Отдельный модуль, а не импорт из
`encoded_blob.py`, — потому что тот тянет presidio, а юнит-тесты гейта должны
идти на голом Python.
"""

from __future__ import annotations

import math
from bisect import bisect_right
from typing import Any, List

from blob_pattern import BLOB_RE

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


def _blob_bounds(text: str):
    """Начала и концы кандидатов-блобов в тексте, по возрастанию.

    Регулярка импортирована из `encoded_blob.py` — тот же алфавит, по которому
    детектор решает, что перед ним закодированный блоб. Отдельные списки нужны
    ради bisect: спанов бывает много, а блобов в длинном промпте — сотни.
    """
    starts: List[int] = []
    ends: List[int] = []
    for match in BLOB_RE.finditer(text):
        starts.append(match.start())
        ends.append(match.end())
    return starts, ends


def _inside_blob(start: int, end: int, blob_starts: List[int], blob_ends: List[int]) -> bool:
    """Лежит ли спан целиком внутри одного кандидата-блоба.

    Матчи регулярки не пересекаются и отсортированы, поэтому достаточно
    последнего блоба, начавшегося не позже спана: если он не накрывает спан,
    не накроет и никакой другой.

    Частичное перекрытие блобом НЕ считается ложным срабатыванием: такой спан
    наполовину состоит из открытого текста, и срезать его целиком значило бы
    оставить половину реальных ПДн без маски.
    """
    index = bisect_right(blob_starts, start) - 1
    if index < 0:
        return False
    return end <= blob_ends[index]


def filter_noise_spans(results: List[Any], text: str) -> List[Any]:
    """Убрать из готовых спанов PERSON/LOCATION случайные строки и куски блобов."""
    if not text:
        return results
    kept = []
    # Интервалы блобов считаем лениво: в обычном промпте PERSON/LOCATION либо
    # нет, либо они не проходят первый гейт, и лишний regex-проход по всему
    # тексту на каждом запросе не нужен.
    blob_starts: List[int] = []
    blob_ends: List[int] = []
    bounds_ready = False
    for item in results:
        if item.entity_type not in ("PERSON", "LOCATION"):
            kept.append(item)
            continue
        span_text = text[item.start:item.end]
        if _is_noise(span_text):
            continue
        if not bounds_ready:
            blob_starts, blob_ends = _blob_bounds(text)
            bounds_ready = True
        if _inside_blob(item.start, item.end, blob_starts, blob_ends):
            continue
        kept.append(item)
    return kept
