"""Вставить регистрацию дополнительных распознавателей в app.py образа Presidio.

Регистрируются:
- русские распознаватели из presidio-ru-recognizers (ИНН/СНИЛС/ОГРН/ОГРНИП/
  паспорт/телефон/р-с с проверкой контрольных сумм);
- разнесённые пробелами ИНН/СНИЛС, паспорт «серия … номер …», городской телефон;
- латинский NER на en-модели (только на латинских фрагментах).

Скрипт выполняется на этапе сборки. Если анкор не найден — падаем с ошибкой:
образ без распознавателей молча собрать нельзя.
"""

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
)
MARKER = "LatinSpacyRecognizer()"
NORMALIZE_ANCHOR = "                batch = req_data.text if batch_request else [req_data.text]"
NORMALIZE_REPLACEMENT = (
    "                # '|' ломает NER на markdown-таблицах: меняем на пробел,\n"
    "                # длина сохраняется, поэтому смещения остаются валидными\n"
    "                # для оригинального текста (LiteLLM режет по ним).\n"
    "                _raw_text = req_data.text if batch_request else [req_data.text]\n"
    "                batch = [t.replace('|', ' ') if isinstance(t, str) else t for t in _raw_text]"
)

DEDUPE_ANCHOR = (
    "                for recognizer_result_list in iterator:\n"
    "                    _exclude_attributes_from_dto(recognizer_result_list)\n"
    "                    results.append(recognizer_result_list)"
)
DEDUPE_REPLACEMENT = (
    "                from dedupe import clamp_to_cells, dedupe_overlaps\n"
    "                for _pos, recognizer_result_list in enumerate(iterator):\n"
    "                    _exclude_attributes_from_dto(recognizer_result_list)\n"
    "                    _cell_text = _raw_text[_pos] if _pos < len(_raw_text) else ''\n"
    "                    results.append(\n"
    "                        dedupe_overlaps(\n"
    "                            clamp_to_cells(recognizer_result_list, _cell_text),\n"
    "                            _cell_text,\n"
    "                        )\n"
    "                    )"
)

source = open(PATH, encoding="utf-8").read()

# 1. Регистрация распознавателей
if MARKER not in source:
    count = source.count(ANCHOR)
    if count != 1:
        sys.exit(f"ERROR: anchor found {count} times in {PATH}; presidio app.py changed")
    source = source.replace(ANCHOR, INJECT + ANCHOR)

# 2. Нормализация '|' перед анализом (смещения не меняются)
if "t.replace('|', ' ')" not in source:
    count = source.count(NORMALIZE_ANCHOR)
    if count != 1:
        sys.exit(f"ERROR: normalize anchor found {count} times in {PATH}")
    source = source.replace(NORMALIZE_ANCHOR, NORMALIZE_REPLACEMENT)

# 3. Снятие пересекающихся спанов (два распознавателя на одно ФИО и т.п.)
if "dedupe_overlaps" not in source:
    count = source.count(DEDUPE_ANCHOR)
    if count != 1:
        sys.exit(f"ERROR: dedupe anchor found {count} times in {PATH}")
    source = source.replace(DEDUPE_ANCHOR, DEDUPE_REPLACEMENT)

open(PATH, "w", encoding="utf-8").write(source)

check = open(PATH, encoding="utf-8").read()
assert MARKER in check and "get_extra_recognizers" in check
assert "t.replace('|', ' ')" in check
assert "dedupe_overlaps" in check
print("patched", PATH)
