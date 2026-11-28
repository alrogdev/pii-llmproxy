#!/usr/bin/env python3
"""Юнит-тесты нормализации повреждённых PII-токенов — без стенда и модели.

Модуль `presidio_token_normalize.py` не тянет ни litellm, ни presidio, поэтому
проверяется напрямую на голом python3, как и test_noise_guard:

  python3 presidio/tests/test_token_normalize.py

Что фиксируем: все повреждённые формы (`< PERSON_1 >`, `<PERSON 1>`,
`&lt;PERSON_1&gt;`, `` `<PERSON_1>` ``, `<PERSON-1>` и др.) разворачиваются
в оригинал; каноническое поведение litellm не меняется (substring-replace +
fallback для обрезанного хвоста); чужие `<...>`-записи и неизвестные номера
семейства не трогаются, а удачные развороты не увеличивают счётчик
unresolved_tokens.
"""

import json
import sys
from pathlib import Path

# Пути к модулю: в репозитории — «на три уровня вверх и в litellm/guardrails»,
# в контейнере LiteLLM файл пробника живёт в /tmp, а смонтированные модули
# guardrail'а — в /app/guardrails. Работаем в обеих ситуациях.
_FOR_CANDIDATES = [
    Path(__file__).resolve().parent.parent.parent / "litellm" / "guardrails",
    Path("/app/guardrails"),
]
for _guardrails in _FOR_CANDIDATES:
    if (_guardrails / "presidio_token_normalize.py").exists():
        sys.path.insert(0, str(_guardrails))
        break


from presidio_token_normalize import (  # noqa: E402  (импорт после правки sys.path)
    count_unresolved_tokens,
    normalize_and_unmask,
    restore_damaged_tokens,
    unmask_canonical,
)

TOKENS = {
    "<PERSON_1>": "Иванов Пётр Сергеевич",
    "<PHONE_1>": "+7 (495) 500-55-50",
    "<INN_RU_1>": "7707083893",
    "<PERSON_10>": "Смирнова Анна",
}

counter = {"passed": 0, "total": 0}


def check(name, actual, expected):
    ok = actual == expected
    counter["passed"] += 1 if ok else 0
    counter["total"] += 1
    print(f"[{'OK  ' if ok else 'FAIL'}] {name}")
    if not ok:
        print(f"      ожидалось: {expected!r}")
        print(f"      получено:  {actual!r}")


def main() -> int:
    # --- повреждённые формы разворачиваются в оригинал ---
    check("пробелы внутри скобок", restore_damaged_tokens("< PERSON_1 >", TOKENS),
          "Иванов Пётр Сергеевич")
    check("подчёркивание заменено пробелом", restore_damaged_tokens("<PERSON 1>", TOKENS),
          "Иванов Пётр Сергеевич")
    check("HTML-сущности вместо угловых скобок",
          restore_damaged_tokens("&lt;PERSON_1&gt;", TOKENS), "Иванов Пётр Сергеевич")
    check("HTML-сущности + пробелы", restore_damaged_tokens("&lt; PERSON 1 &gt;", TOKENS),
          "Иванов Пётр Сергеевич")
    check("в обратных кавычках (markdown-код)", restore_damaged_tokens("`<PERSON_1>`", TOKENS),
          "`Иванов Пётр Сергеевич`")
    check("в двойных обратных кавычках", restore_damaged_tokens("``<PERSON_1>``", TOKENS),
          "``Иванов Пётр Сергеевич``")
    check("кавычки с внутренними пробелами", restore_damaged_tokens("` <PERSON_1> `", TOKENS),
          "`Иванов Пётр Сергеевич`")
    check("подчёркивание заменено дефисом", restore_damaged_tokens("<PERSON-1>", TOKENS),
          "Иванов Пётр Сергеевич")
    check("подчёркивание выброшено", restore_damaged_tokens("<PERSON1>", TOKENS),
          "Иванов Пётр Сергеевич")
    check("повреждённый PHONE", restore_damaged_tokens("позвонить: < PHONE 1 >", TOKENS),
          "позвонить: +7 (495) 500-55-50")
    check("повреждённый INN_RU", restore_damaged_tokens("&lt;INN_RU 1&gt;", TOKENS),
          "7707083893")
    check("несколько повреждений в одном тексте",
          restore_damaged_tokens("<PERSON 1> и < PERSON_1 > и `<PERSON_1>`", TOKENS),
          "Иванов Пётр Сергеевич и Иванов Пётр Сергеевич и `Иванов Пётр Сергеевич`")
    check("два разных человека в одном тексте",
          restore_damaged_tokens("<PERSON10> и <PERSON 1>", TOKENS),
          "Смирнова Анна и Иванов Пётр Сергеевич")
    check("PERSON_10 не разворачивается как PERSON_1",
          restore_damaged_tokens("<PERSON_10>", TOKENS), "Смирнова Анна")

    # --- что трогать нельзя ---
    check("чужой тег кода не тронут", restore_damaged_tokens("код: <MAX_TOKENS_1>", TOKENS),
          "код: <MAX_TOKENS_1>")
    check("неизвестный номер семейства не разворачивается",
          restore_damaged_tokens("<PERSON_7>", TOKENS), "<PERSON_7>")
    check("HTML-тег в сущностях не тронут", restore_damaged_tokens("&lt;div&gt;", TOKENS),
          "&lt;div&gt;")
    check("пустой словарь — текст без изменений",
          restore_damaged_tokens("<PERSON 1>", {}), "<PERSON 1>")

    # --- каноническое поведение litellm не меняется ---
    check("канонический substring-replace", unmask_canonical("a <PERSON_1> b", TOKENS),
          "a Иванов Пётр Сергеевич b")
    check("fallback для обрезанного хвоста", unmask_canonical("данные: <PERSON", TOKENS),
          "данные: Иванов Пётр Сергеевич")

    # --- полный путь + счётчик ---
    check("normalize_and_unmask: повреждённая форма развёрнута",
          normalize_and_unmask("< PERSON_1 >", TOKENS)[0], "Иванов Пётр Сергеевич")
    check("unresolved=0 при удачном развороте повреждённой формы",
          normalize_and_unmask("< PERSON_1 >", TOKENS)[1], 0)
    check("unresolved=1 для неизвестного номера",
          count_unresolved_tokens("ответ: <PERSON_7> конец", TOKENS), 1)
    check("unresolved=2 для двух остатков",
          count_unresolved_tokens("<PERSON_7> и < PHONE 1 >", TOKENS), 2)
    check("unresolved=0, если токенов в тексте нет вовсе",
          count_unresolved_tokens("обычный текст про <div> и code", TOKENS), 0)

    print(json.dumps(counter))
    return 0 if counter["passed"] == counter["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
