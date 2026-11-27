#!/usr/bin/env python3
"""Скачать дообученную ru-модель ФИО/адресов в build context анализатора.

Модель: alrosait/spacy_ru_core_news_lg_pii (Apache-2.0), коммит зафиксирован.
Размер ~640 МБ, в репозиторий не коммитится (см. .gitignore).

Запуск (из корня репозитория):
    python3 presidio/analyzer/scripts/fetch_ru_pii_model.py

Почему не на этапе `docker build`: загрузка 640 МБ с huggingface.co из сборочного
окружения рвётся по таймауту (HEAD-запросы отваливаются даже с
HF_HUB_DOWNLOAD_TIMEOUT=600). Надёжнее скачать один раз и передать в контекст.

Если сети нет — модель можно не ставить: уберите `COPY ru_pii ...` и
`RUN python -c "... spacy.load('/app/models/ru_pii')"` из Dockerfile и
строку про PiiNameAddressRecognizer из register_ru.py. Тогда распознавание
ФИО/адресов будет только базовой моделью ru_core_news_lg (хуже на адресах).
"""

from __future__ import annotations

import os
import sys

REPO_ID = "alrosait/spacy_ru_core_news_lg_pii"
REVISION = "8e0d9e49ae62dcb0772f8d8599ed3ffe28d43d7d"
TARGET = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ru_pii")


def main() -> int:
    try:
        from huggingface_hub import snapshot_download
    except ImportError:
        print("Нужен пакет huggingface_hub:\n  pip install 'huggingface_hub==0.26.2'", file=sys.stderr)
        return 1

    # Дефолтный таймаут чтения (10 с) рвёт загрузку на медленных каналах.
    os.environ.setdefault("HF_HUB_DOWNLOAD_TIMEOUT", "600")
    os.environ.setdefault("HF_HUB_ETAG_TIMEOUT", "120")

    os.makedirs(TARGET, exist_ok=True)
    print(f"Скачиваю {REPO_ID}@{REVISION[:8]} -> {TARGET}")
    snapshot_download(repo_id=REPO_ID, revision=REVISION, local_dir=TARGET, max_workers=3)

    total = sum(
        os.path.getsize(os.path.join(root, name))
        for root, _, files in os.walk(TARGET)
        for name in files
    )
    print(f"Готово: {total / 1e6:.0f} МБ")

    try:
        import spacy

        nlp = spacy.load(TARGET)
        ents = [(e.text, e.label_) for e in nlp("Иванов Пётр Сергеевич").ents]
        print("Проверка загрузки:", ents or "модель загрузилась, но сущностей нет")
        if not ents:
            print("ВНИМАНИЕ: модель не находит ФИО — проверьте целостность загрузки", file=sys.stderr)
            return 1
    except ImportError:
        print("spacy не установлен локально — проверку загрузки пропускаю "
              "(она выполнится на этапе сборки образа)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
