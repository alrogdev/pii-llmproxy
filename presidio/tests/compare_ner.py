#!/usr/bin/env python3
"""Сравнение двух ru-NER: базовая ru_core_news_lg против PII-модели alrosait.

Запуск внутри контейнера анализатора (там обе модели):
  docker cp compare_ner.py litellm-presidio-analyzer-1:/tmp/ && \
    docker exec litellm-presidio-analyzer-1 python /tmp/compare_ner.py

Показывает: что находит каждая модель, и какая доля текста остаётся видимой
после маскировки её спанов (чем меньше — тем лучше защита).
"""

import spacy

SAMPLES = {
    "ФИО прямое": "Клиент Иванов Пётр Сергеевич подписал акт.",
    "ФИО косвенный падеж": "передайте документы Иванову Петру Сергеевичу",
    "Фамилия + инициалы": "Иванов П.С. оплатил счёт",
    "Инициалы перед фамилией": "П.С. Иванов оплатил счёт",
    "Только фамилия": "клиент Петров подписал акт",
    "Редкая фамилия": "Кукушкин Виталий Олегович прибыл",
    "Двойная фамилия": "Щербак-Жуков Илья Павлович прибыл",
    "Восточная фамилия": "Мамедов Эльдар оглы прибыл",
    "Имя без фамилии": "Пётр Сергеевич, подойдите на стойку",
    "Адрес с городом": "адрес: г. Москва, ул. Тверская, д. 1, кв. 5",
    "Адрес без города": "прописан по адресу: ул. Ленина, д. 5, кв. 12",
    "Адрес область/город": "Московская область, г. Химки, ул. Победы, 3",
    "Адрес проспект": "пр-т Мира, 12",
    "Адрес деревня": "дер. Ивановка, д. 7",
}


def spans(doc, wanted):
    return [(e.label_, e.text, e.start_char, e.end_char) for e in doc.ents if e.label_ in wanted]


def coverage(items, text_len):
    total = sum(end - start for _, _, start, end in items)
    return total / text_len if text_len else 0.0


def main() -> None:
    base = spacy.load("ru_core_news_lg")
    pii = spacy.load("/app/models/ru_pii")

    print(f"{'кейс':26s} | {'ru_core_news_lg':38s} | {'PII-модель'}")
    print("-" * 110)
    stats = {"same": 0, "pii_better": 0, "base_better": 0}
    for name, text in SAMPLES.items():
        b = spans(base(text), {"PER", "LOC", "ORG"})
        p = spans(pii(text), {"NAME", "ADDRESS"})
        b_txt = "; ".join(f"{t!r}" for _, t, _, _ in b) or "—"
        p_txt = "; ".join(f"{t!r}" for _, t, _, _ in p) or "—"
        print(f"{name:26s} | {b_txt[:38]:38s} | {p_txt[:44]}")

        b_cov, p_cov = coverage(b, len(text)), coverage(p, len(text))
        if abs(b_cov - p_cov) < 0.02:
            stats["same"] += 1
        elif p_cov > b_cov:
            stats["pii_better"] += 1
        else:
            stats["base_better"] += 1

    print("-" * 110)
    print("по покрытию текста:", stats)


if __name__ == "__main__":
    main()
