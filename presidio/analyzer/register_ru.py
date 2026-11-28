"""Вставить регистрацию дополнительных распознавателей в app.py образа Presidio.

Регистрируются:
- русские распознаватели из presidio-ru-recognizers (ИНН/СНИЛС/ОГРН/ОГРНИП/
  паспорт/телефон/р-с с проверкой контрольных сумм);
- разнесённые пробелами ИНН/СНИЛС, паспорт «серия … номер …», городской телефон;
- латинский NER на en-модели (только на латинских фрагментах);
- секреты и ключи из presidio/analyzer/secrets_recognizers.py.

Скрипт выполняется на этапе сборки. Если анкор не найден — падаем с ошибкой:
образ без распознавателей молча собрать нельзя.

Рядом с дедупликацией добавляется поиск закодированных блобов
(presidio/analyzer/encoded_blob.py): раскодированный base64/hex прогоняется
через внутренний движок, и при наличии ПДн на блоб ставится один спан
ENCODED_BLOB — иначе base64-вставка от лога уходит незамеченной. Своего
распознавателя у типа нет, поэтому в реестр кладётся пустая заглушка
EncodedBlobRecognizer: без неё presidio не считает сущность существующей
и роняет запрос entities=["ENCODED_BLOB"] в 500 «No matching recognizers».

Здесь же ставится нормализация текста перед анализом: '|' и типографские
символы (дефисы, небазовые пробелы, zero-width) заменяются 1:1, чтобы
распознаватели их видели, а смещения спанов оставались валидными.
"""

import os
import sys

PATH = "/app/app.py"
ANCHOR = "        self.batch_engine = BatchAnalyzerEngine(self.engine)"
INJECT = (
    "        from presidio_ru_recognizers import register_all_ru_recognizers\n"
    "        register_all_ru_recognizers(self.engine.registry)\n"
    "        try:\n"
    "            self.engine.registry.remove_recognizer(\"BankAccountRfRecognizer\")\n"
    "        except Exception:\n"
    "            self.logger.warning(\"BankAccountRfRecognizer не отключён\")\n"
    "        from bank_account_gate import BankAccountGateRecognizer\n"
    "        self.engine.registry.add_recognizer(BankAccountGateRecognizer())\n"
    "        from extra_recognizers import get_extra_recognizers\n"
    "        for _extra in get_extra_recognizers():\n"
    "            self.engine.registry.add_recognizer(_extra)\n"
    "        from latin_ner import LatinSpacyRecognizer\n"
    "        self.engine.registry.add_recognizer(LatinSpacyRecognizer())\n"
    "        from ru_pii_ner import PiiNameAddressRecognizer\n"
    "        self.engine.registry.add_recognizer(PiiNameAddressRecognizer())\n"
    "        from secrets_recognizers import get_secret_recognizers\n"
    "        for _secret in get_secret_recognizers():\n"
    "            self.engine.registry.add_recognizer(_secret)\n"
    # Тип ENCODED_BLOB ставит пост-обработка, а не распознаватель, но реестр
    # presidio считает сущность существующей только при наличии распознавателя:
    # без этой пустой заглушки запрос entities=["ENCODED_BLOB"] падает
    # ValueError «No matching recognizers» (HTTP 500 -> шлюз с fail_open:true
    # отдаёт промпт без маскировки), а любой блоб пишет WARNING об отсутствии
    # распознавателя. Заглушка ничего не находит, спаны даёт find_blob_spans.
    "        from encoded_blob import get_blob_recognizers\n"
    "        for _blob_recognizer in get_blob_recognizers():\n"
    "            self.engine.registry.add_recognizer(_blob_recognizer)\n"
)
MARKER = "LatinSpacyRecognizer()"
NORMALIZE_ANCHOR = "                batch = req_data.text if batch_request else [req_data.text]"
# Таблица строго 1:1 (символ → символ): длина текста после замены не меняется,
# иначе смещения спанов «поедут» и LiteLLM разрежет текст не в тех местах.
# Дефисоподобные ломают шаблоны телефонов/СНИЛС, прочие пробелы и zero-width —
# шаблоны с границами слов; всё это распознаватели не видят в исходном виде.
NORMALIZE_MAP_CODE = (
    "                # '|' ломает NER на markdown-таблицах; типографские дефисы\n"
    "                # (U+2010-2015, минус, FE63), небазовые пробелы и zero-width\n"
    "                # не совпадают с шаблонами телефонов/ИНН. Меняем по таблице\n"
    "                # 1:1 через t.translate: длина сохраняется, поэтому смещения\n"
    "                # остаются валидными для оригинального текста (LiteLLM режет\n"
    "                # по ним), а raw_text уходит в clamp_to_cells как есть.\n"
    "                _UNI_TO_ASCII = {\n"
    "                    # '|' ломает NER на markdown-таблицах\n"
    "                    0x7C: ' ',\n"
    "                    # дефисоподобные -> '-'\n"
    "                    0x2010: '-', 0x2011: '-', 0x2012: '-', 0x2013: '-',\n"
    "                    0x2014: '-', 0x2015: '-', 0x2212: '-', 0xFE63: '-',\n"
    "                    # прочие пробелы -> ' '\n"
    "                    0x00A0: ' ', 0x2007: ' ', 0x2009: ' ', 0x202F: ' ',\n"
    "                    0x205F: ' ', 0x3000: ' ',\n"
    "                    # zero-width -> ' ' (просто удалить нельзя: сместятся индексы)\n"
    "                    0x200B: ' ', 0x200C: ' ', 0x200D: ' ', 0xFEFF: ' ',\n"
    "                    0x2060: ' ',\n"
    "                }\n"
    "                _raw_text = req_data.text if batch_request else [req_data.text]\n"
    "                batch = [t.translate(_UNI_TO_ASCII) if isinstance(t, str) else t for t in _raw_text]"
)

DEDUPE_ANCHOR = (
    "                for recognizer_result_list in iterator:\n"
    "                    _exclude_attributes_from_dto(recognizer_result_list)\n"
    "                    results.append(recognizer_result_list)"
)
DEDUPE_REPLACEMENT = (
    "                from dedupe import clamp_to_cells, dedupe_overlaps\n"
    "                from encoded_blob import BlobBudget, find_blob_spans\n"
    "                _entities = req_data.entities or []\n"
    "                # Декодирование блоба — это full NER-проход по раскодированному\n"
    "                # тексту, поэтому гоняем его только когда ENCODED_BLOB вообще\n"
    "                # запрошен: поведение совпадает с остальными типами (секция\n"
    "                # pii_entities_config шлюза решает, искать или нет).\n"
    "                _blob_budget = (\n"
    "                    BlobBudget() if (\"ENCODED_BLOB\" in _entities or not _entities) else None\n"
    "                )\n"
    "                for _pos, recognizer_result_list in enumerate(iterator):\n"
    "                    _exclude_attributes_from_dto(recognizer_result_list)\n"
    "                    _cell_text = _raw_text[_pos] if _pos < len(_raw_text) else ''\n"
    "                    _blob_spans = (\n"
    "                        find_blob_spans(\n"
    "                            _cell_text, self.engine, req_data.language,\n"
    "                            req_data.entities, _blob_budget,\n"
    "                        )\n"
    "                        if _blob_budget is not None else []\n"
    "                    )\n"
    "                    results.append(\n"
    "                        dedupe_overlaps(\n"
    "                            clamp_to_cells(\n"
    "                                list(recognizer_result_list) + _blob_spans, _cell_text,\n"
    "                            ),\n"
    "                            _cell_text,\n"
    "                        )\n"
    "                    )"
)

source = open(PATH, encoding="utf-8").read()

# 0. KPP: регистрация идёт через get_extra_recognizers() (тот же anchors-механизм,
#    что у остальных «extra»), но сборка обязана упасть громко, если класс пропал
#    из extra_recognizers.py — образ без КПП-распознавателя молча собрать нельзя.
_KPP_SRC = "/app/extra_recognizers.py"
if os.path.exists(_KPP_SRC) and "class KppRecognizer" not in open(_KPP_SRC, encoding="utf-8").read():
    sys.exit(f"ERROR: KppRecognizer отсутствует в {_KPP_SRC}; KPP не будет распознаваться")

# 1. Регистрация распознавателей
if MARKER not in source:
    count = source.count(ANCHOR)
    if count != 1:
        sys.exit(f"ERROR: anchor found {count} times in {PATH}; presidio app.py changed")
    source = source.replace(ANCHOR, INJECT + ANCHOR)

# 2. Нормализация символов перед анализом (смещения не меняются)
if "_UNI_TO_ASCII" not in source:
    count = source.count(NORMALIZE_ANCHOR)
    if count != 1:
        sys.exit(f"ERROR: normalize anchor found {count} times in {PATH}")
    source = source.replace(NORMALIZE_ANCHOR, NORMALIZE_MAP_CODE)

# 3. Снятие пересекающихся спанов (два распознавателя на одно ФИО и т.п.)
if "dedupe_overlaps" not in source:
    count = source.count(DEDUPE_ANCHOR)
    if count != 1:
        sys.exit(f"ERROR: dedupe anchor found {count} times in {PATH}")
    source = source.replace(DEDUPE_ANCHOR, DEDUPE_REPLACEMENT)

open(PATH, "w", encoding="utf-8").write(source)

check = open(PATH, encoding="utf-8").read()
assert MARKER in check and "get_extra_recognizers" in check
assert "_UNI_TO_ASCII" in check
assert "dedupe_overlaps" in check
assert "find_blob_spans" in check
assert "get_blob_recognizers" in check
assert "get_secret_recognizers" in check
print("patched", PATH)
