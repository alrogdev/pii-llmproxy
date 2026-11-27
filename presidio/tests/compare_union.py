#!/usr/bin/env python3
"""Сколько текста скрывается: только базовая NER против двух моделей вместе.

Считает долю символов, попадающих в маскируемые спаны, для трёх вариантов:
базовая ru_core_news_lg, только PII-модель, и объединение с дедупом пересечений
(так работает анализатор сейчас).
"""

import spacy

SAMPLES = [
    "Клиент Иванов Пётр Сергеевич подписал акт.",
    "передайте документы Иванову Петру Сергеевичу",
    "Иванов П.С. оплатил счёт",
    "П.С. Иванов оплатил счёт",
    "клиент Петров подписал акт",
    "Кукушкин Виталий Олегович прибыл",
    "Щербак-Жуков Илья Павлович прибыл",
    "Мамедов Эльдар оглы прибыл",
    "Пётр Сергеевич, подойдите на стойку",
    "адрес: г. Москва, ул. Тверская, д. 1, кв. 5",
    "прописан по адресу: ул. Ленина, д. 5, кв. 12",
    "Московская область, г. Химки, ул. Победы, 3",
    "пр-т Мира, 12",
    "дер. Ивановка, д. 7",
]

BASE_LABELS = {"PER", "LOC", "ORG"}
PII_LABELS = {"NAME", "ADDRESS"}


def spans(doc, labels):
    return [(e.start_char, e.end_char) for e in doc.ents if e.label_ in labels]


def dedupe(primary, secondary):
    """Объединение с приоритетом длинного спана (как dedupe.py в анализаторе)."""
    merged = sorted(primary + secondary, key=lambda s: -(s[1] - s[0]))
    kept = []
    for span in merged:
        if any(span[0] < k[1] and k[0] < span[1] for k in kept):
            continue
        kept.append(span)
    return kept


def coverage(items, text):
    covered = sum(end - start for start, end in items)
    return min(covered / len(text), 1.0)


def main() -> None:
    base = spacy.load("ru_core_news_lg")
    pii = spacy.load("/app/models/ru_pii")

    totals = {"base": 0.0, "pii": 0.0, "both": 0.0}
    print(f"{'кейс':48s} base   pii    both")
    for text in SAMPLES:
        b = spans(base(text), BASE_LABELS)
        p = spans(pii(text), PII_LABELS)
        both = dedupe(b, p)
        cb, cp, cc = coverage(b, text), coverage(p, text), coverage(both, text)
        totals["base"] += cb
        totals["pii"] += cp
        totals["both"] += cc
        print(f"{text[:48]:48s} {cb:5.0%} {cp:5.0%} {cc:5.0%}")

    n = len(SAMPLES)
    print("-" * 70)
    print(f"среднее покрытие: базовая {totals['base'] / n:.0%}, "
          f"PII-модель {totals['pii'] / n:.0%}, вместе {totals['both'] / n:.0%}")


if __name__ == "__main__":
    main()
