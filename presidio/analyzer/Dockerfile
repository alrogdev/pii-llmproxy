# Presidio Analyzer с русским NLP + распознавателями РФ.
# Базовый образ — штатный, пин по тегу (2.2.362 = последняя стабильная на MCR).
FROM mcr.microsoft.com/presidio-analyzer:2.2.362

USER root

# Русские распознаватели (MIT, github.com/brikkoAI/presidio-ru-recognizers):
# ИНН/СНИЛС/ОГРН/ОГРНИП с проверкой контрольных сумм, паспорт РФ, телефон +7/8,
# расчётный счёт. Вендорим исходники, а не `pip install git+…`: в образе нет git,
# а пакет чистый (единственная зависимость — сам presidio-analyzer). Зафиксировано
# коммитом 431a6fb359fef3d52e9a4493894a8843584a4fee.
COPY ru-rec/presidio_ru_recognizers /tmp/presidio_ru_recognizers
COPY ru-rec/LICENSE /tmp/presidio_ru_recognizers/LICENSE
RUN cp -a /tmp/presidio_ru_recognizers \
      "$(python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')/presidio_ru_recognizers"

COPY latin_ner.py extra_recognizers.py ru_pii_ner.py bank_account_gate.py dedupe.py tech_terms.txt secrets_recognizers.py encoded_blob.py blob_pattern.py noise_guard.py /app/
# Вендорим и сервер приложений: в нём профили детекции (fast/balanced/max)
# и паттерн-движок. Без app.py из build-контекста /app/app.py был бы
# ванильный апстримный, не совместимый с нашими распознавателями.
COPY app.py /app/app.py
RUN cp -a /app/latin_ner.py /app/extra_recognizers.py /app/ru_pii_ner.py \
      /app/bank_account_gate.py /app/dedupe.py /app/secrets_recognizers.py \
      /app/encoded_blob.py /app/blob_pattern.py /app/noise_guard.py \
      "$(python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')/"

# Дообученная ru-модель ФИО/адресов (alrosait/spacy_ru_core_news_lg_pii, Apache-2.0).
# Вендорим в build context (640 МБ): загрузка с HF на этапе сборки рвётся
# по таймауту. Коммит зафиксирован: 8e0d9e49ae62dcb0772f8d8599ed3ffe28d43d7d.
# Перекачать при необходимости:
#   docker run --rm -u root -e HF_HUB_DOWNLOAD_TIMEOUT=600 \
#     -v $PWD/ru_pii:/out --entrypoint sh <этот образ> -c \
#     "pip install huggingface_hub==0.26.2 && python -c \
#      \"from huggingface_hub import snapshot_download; \
#        snapshot_download(repo_id='alrosait/spacy_ru_core_news_lg_pii', \
#        revision='8e0d9e49ae62dcb0772f8d8599ed3ffe28d43d7d', local_dir='/out')\""
COPY ru_pii /app/models/ru_pii
RUN python -c "import spacy; nlp = spacy.load('/app/models/ru_pii'); \
      assert nlp('Иванов Пётр').ents, 'model loads but finds no entities'; print('ru_pii ok')"

COPY ru_nlp.yaml /app/ru_nlp.yaml
COPY analyzer.yaml /app/analyzer.yaml

# Модель spaCy скачивается штатным скриптом образа (в 2.2.362 он умеет только --conf_file).
RUN python install_nlp_models.py --conf_file /app/ru_nlp.yaml

# Регистрация Python-классов распознавателей: реестр Presidio умеет только
# predefinened/custom-pattern из YAML, произвольные классы — только кодом.
# Анкор обязателен: не совпал — сборка падает, а не собирается без распознавателей.
COPY register_ru.py /app/register_ru.py
RUN python /app/register_ru.py

ENV ANALYZER_CONF_FILE=/app/analyzer.yaml
# Базовый образ задаёт NLP_CONF_FILE / RECOGNIZER_REGISTRY_CONF_FILE, и они имеют
# приоритет над секциями внутри ANALYZER_CONF_FILE. Пустая строка = None,
# поэтому конфиг читается целиком из /app/analyzer.yaml (один файл, один источник правды).
ENV NLP_CONF_FILE=""
ENV RECOGNIZER_REGISTRY_CONF_FILE=""

RUN chown -R 1001:1001 /app/analyzer.yaml /app/register_ru.py
USER 1001
