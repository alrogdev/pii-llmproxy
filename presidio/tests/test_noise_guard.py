#!/usr/bin/env python3
"""Юнит-тесты шумового гейта (noise_guard) — без контейнера, стенда и модели.

Гейт — почти чистая функция над текстом спана, поэтому проверяется напрямую:
импортируем модуль из `presidio/analyzer` и подаём спаны с оффсетами. Ни
анализатора, ни LiteLLM, ни сети не нужно:

  python3 presidio/tests/test_noise_guard.py

Гейт не тянет presidio: регулярка блоба живёт в `blob_pattern.py`, модуле без
зависимостей, поэтому тест идёт на голом Python — ни образа, ни модели.

Зачем отдельный набор: матрица покрывает гейт тремя e2e-кейсами и проверяет
лишь «спан не вернулся». Здесь зафиксированы границы порогов и, главное, что
гейт НЕ трогает реальные ФИО/города — цена ошибки в эту сторону выше (пропуск
ПДн), чем лишняя маска.
"""

import json
import sys
from pathlib import Path

ANALYZER_DIR = Path(__file__).resolve().parent.parent / "analyzer"
sys.path.insert(0, str(ANALYZER_DIR))


from noise_guard import (  # noqa: E402  (импорт после правки sys.path)
    MIN_SPAN_LENGTH,
    SHANNON_BITS_MAX,
    UPPER_DIGIT_RATIO_MAX,
    VOWEL_RATIO_MIN,
    _shannon_bits,
    filter_noise_spans,
)


class Span:
    """Минимальный двойник presidio RecognizerResult: тип + оффсеты."""

    def __init__(self, entity_type, start, end):
        self.entity_type = entity_type
        self.start = start
        self.end = end


def kept(entity_type, value):
    """Спан на весь текст: оффсеты 0..len, как у одиночной сущности."""
    return len(filter_noise_spans([Span(entity_type, 0, len(value))], value)) == 1


def dropped(entity_type, value):
    return len(filter_noise_spans([Span(entity_type, 0, len(value))], value)) == 0


def spans_in(text, *values):
    """Спаны PERSON по вхождениям подстрок — без магических оффсетов."""
    found = []
    for value in values:
        start = text.index(value)
        found.append(Span("PERSON", start, start + len(value)))
    return found


CASES = []


def case(name, fn):
    CASES.append((name, fn))


# --- keep: реальные ФИО, имена, города гейт не должен есть ---

case("keep: ФИО из трёх слов", lambda: kept("PERSON", "Иванов Пётр Сергеевич"))
case("keep: двусловное ФИО", lambda: kept("PERSON", "Иванов Пётр"))
case("keep: короткое имя «Пётр»", lambda: kept("PERSON", "Пётр"))
case("keep: имя с дефисом «Анна-Мария»", lambda: kept("PERSON", "Анна-Мария"))
case("keep: фамилия с суффиксом -ский", lambda: kept("PERSON", "Константинопольский"))
case("keep: фамилия с суффиксом -ов", lambda: kept("PERSON", "Смирнов"))
case("keep: двойная фамилия «Иванов-Петров»", lambda: kept("PERSON", "Иванов-Петров"))
case("keep: латиница с нормальной плотностью гласных", lambda: kept("PERSON", "Johnson"))
case("keep: город кириллицей", lambda: kept("LOCATION", "Екатеринбург"))
case("keep: город с дефисом", lambda: kept("LOCATION", "Санкт-Петербург"))

# --- keep: JWT-сегмент сам по себе проходит гейт ---
# Не изъян теста, а зафиксированное свойство: гласные-богатые сегменты JWT
# (доля гласных 0.45, заглавных 0.55) все три порога проходят. Кейс матрицы
# «JWT-токен в поле» зелёный потому, что токен целиком съедается
# SECRET_TOKEN и NER по сегментам не стреляет, — а не потому, что гейт их
# отбрасывает.
case("keep: JWT-сегмент как отдельный спан", lambda: kept("PERSON", "eyJhbGciOiJIUzI1NiJ9"))

# --- filter: случайные строки и коды ---

case("filter: обрывок base64 LjRhywg", lambda: dropped("PERSON", "LjRhywg"))
case("filter: склейка коротких обрывков", lambda: dropped("PERSON", "bQl9jQn9"))
case("filter: AWS-идентификатор", lambda: dropped("PERSON", "AKIAIOSFODNN7EXAMPLE"))
case("filter: hex-фрагмент", lambda: dropped("LOCATION", "6d795f646f63756d656e74"))

# --- гейт считается по оффсетам, а не по всей строке ---
_CONTEXT = "код LjRhywg, клиент Иванов Пётр"
case(
    "filter: шум рядом с настоящим ФИО",
    lambda: [s.start for s in filter_noise_spans(
        spans_in(_CONTEXT, "LjRhywg", "Иванов Пётр"), _CONTEXT)] == [_CONTEXT.index("Иванов Пётр")],
)

# --- чужие типы гейт не трогает, даже если текст выглядит шумом ---
case("keep: API_KEY не проверяется", lambda: kept("API_KEY", "AKIAIOSFODNN7EXAMPLE"))
case("keep: EMAIL_ADDRESS не проверяется", lambda: kept("EMAIL_ADDRESS", "LjRhywg"))
case("keep: пустой текст — спаны возвращаются как есть",
     lambda: len(filter_noise_spans([Span("PERSON", 0, 7)], "")) == 1)

# --- спаны внутри распознанного блоба (≥64 символов алфавита base64) ---
# Гейт верит не признакам текста, а тому, что человекописного текста внутри
# блоба быть не может. Обрывок LHQutCy сам по себе пороги проходит, но
# внутри блоба отсекается — именно это закрывает остаток «гласные-богатые
# фрагменты». Частичное перекрытие блобом НЕ отсекается: половина спана
# может быть открытым текстом.
case(
    "filter: гласные-богатый фрагмент внутри блоба",
    lambda: (lambda text: len(filter_noise_spans([Span("PERSON", 3, 10)], text)) == 0)
    ("AAA" + "LHQutCy" + "A" * 57),
)
case(
    "keep: спан частично перекрывает блоб",
    lambda: (lambda text: len(filter_noise_spans([Span("PERSON", 0, 6)], text)) == 1)
    ("Иванов" + "A" * 64),
)

# --- границы порогов ---

# Длина: до MIN_SPAN_LENGTH содержимое не смотрим вовсе.
case(f"граница: спанов короче {MIN_SPAN_LENGTH} не трогаем",
     lambda: kept("PERSON", "qwrtz"))
case(f"граница: ровно {MIN_SPAN_LENGTH} символов без гласных — фильтр",
     lambda: dropped("PERSON", "qwrtzs"))

# Доля гласных: 1/7 = 0.143 < 0.15 — фильтр; 1/6 = 0.167 > 0.15 — keep.
case("граница: гласных 0.143 (< порога) — фильтр", lambda: dropped("PERSON", "qwrtzsy"))
case("граница: гласных 0.167 (> порога) — keep", lambda: kept("PERSON", "qwrtzy"))

# Доля заглавных+цифр: условие строгое (>), ровно 0.6 проходит.
case(f"граница: заглавных ровно {UPPER_DIGIT_RATIO_MAX} — keep",
     lambda: kept("PERSON", "ABCDEfoIjh"))
case("граница: заглавных больше порога — фильтр", lambda: dropped("PERSON", "ABCDEFoIjh"))

# Энтропия: 18 разных символов = 4.17 бит — keep; 20 разных = 4.32 — фильтр.
case(f"граница: энтропия 4.17 бит — keep (< {SHANNON_BITS_MAX})",
     lambda: kept("PERSON", "abcdefghijklmnopqr"))
case("граница: энтропия 4.32 бит — фильтр", lambda: dropped("PERSON", "abcdefghijklmnopqrst"))
case("константа: энтропия по частотам символов", lambda: abs(_shannon_bits("aaaa")) < 1e-9)
case(f"константа: VOWEL_RATIO_MIN = {VOWEL_RATIO_MIN}", lambda: VOWEL_RATIO_MIN == 0.15)


def main():
    passed = 0
    failed = []
    for name, fn in CASES:
        try:
            ok = bool(fn())
        except Exception as exc:  # тест не должен падать трейсбеком
            ok = False
            name = f"{name} — {type(exc).__name__}: {exc}"
        if ok:
            passed += 1
            print(f"[OK ] {name}")
        else:
            failed.append(name)
            print(f"[FAIL] {name}")
    print(json.dumps({"passed": passed, "failed": len(failed), "total": len(CASES)}))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
