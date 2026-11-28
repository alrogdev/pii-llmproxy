"""Нормализация повреждённых PII-токенов перед разворотом + счётчик остатков.

Зачем: модель в ответе переформатирует токен `<PERSON_1>` — превращает его в
`< PERSON_1 >`, `<PERSON 1>`, `&lt;PERSON_1&gt;`, `` `<PERSON_1>` `` и т.п.
Штатный разворот LiteLLM (`OPTIONAL_PresidioPIIMasking._unmask_pii_text`)
делает точный substring-replace по каноническому имени токена, поэтому такую
повреждённую запись не находит — клиент видит артефакт `< PERSON 1 >` вместо
данных. Здесь мы находим повреждённые варианты ДО точного разворота и
восстанавливаем их по словарю `pii_tokens` (токен -> оригинал).

Почему отдельный модуль без импортов: он подключается и юнит-тестами на голом
python3 вне контейнера (`presidio/tests/test_token_normalize.py`), и
guardrail'ом внутри контейнера LiteLLM, где litellm-импорты недоступны
на уровне этого файла.

Безопасность: переписываем ТОЛЬКО те фрагменты текста, которые после
нормализации однозначно совпадают с известным токеном из `pii_tokens`.
Случайные `<...>`-конструкции из кода/разметки ответа не трогаем, а остатки,
которые восстановить не удалось, считаем метрикой `unresolved_tokens`
(сколько токеноподобных записей осталось в тексте клиента).
"""

from __future__ import annotations

import re
from functools import lru_cache

# Открывающая и закрывающая «скобки»: модель может отдать их как HTML-сущности.
_OPEN = r"(?:<|&lt;)"
_CLOSE = r"(?:>|&gt;)"

# Быстрый предфильтр: канонический токен всегда содержит «<», повреждённые
# формы — «&» или обратные кавычки. Если ни одного из этих символов в тексте
# нет, нормализация точно не найдёт кандидатов — не тратим время на регэкспы.
_QUICK_ABORT_CHARS = ("<", "&", "`")


@lru_cache(maxsize=256)
def _damaged_pattern(name: str) -> re.Pattern:
    """Регэксп повреждённых записей конкретного токена.

    Тело имени: подчёркивания модель портит чаще всего — заменяет пробелом,
    дефисом или выбрасывает (`<PERSON 1>`, `<PERSON-1>`, `<PERSON1>`), поэтому
    каждое `_` канонического имени допускает `[пробелы/дефис]*`. Обратные
    кавычки (markdown-код) сохраняем в ответе: они — оформление модели, а не
    часть данных.
    """
    body = re.escape(name.strip("<>")).replace("_", r"[\s_\-]*")
    return re.compile(
        rf"(?P<pre>`{{1,3}}\s*)?"
        rf"{_OPEN}\s*{body}\s*{_CLOSE}"
        rf"(?P<post>\s*`{{1,3}})?"
    )


@lru_cache(maxsize=256)
def _family_pattern(entity: str) -> re.Pattern:
    """Регэксп семейства токенов для подсчёта неразвёрнутых остатков.

    Семейство — часть имени без нумерации (PERSON из PERSON_1): остаток может
    носить любой номер, которого нет в словаре (например, модель выдала
    `<PERSON_7>`, а маскировка дала только PERSON_1.._PERSON_3).
    """
    body = re.escape(entity.strip("<>")).replace("_", r"[\s_\-]*")
    return re.compile(
        rf"(?:{_OPEN}\s*{body}(?:[\s_\-]*\d+)?\s*{_CLOSE})"
    )


def _entity_of(name: str) -> str:
    """Семейство токена: PERSON_1 -> PERSON, INN_RU_1 -> INN_RU.

    Нумерация всегда в хвосте имени, поэтому для семейства снимаем одну (или
    несколько) `_цифры` групп в конце. Скобки сняты заранее: в словаре
    litellm ключи токенов хранятся целиком, вида `<PERSON_1>`.
    """
    bare = name.strip("<>")
    return re.sub(r"(?:_\d+)+$", "", bare) or bare


def restore_damaged_tokens(text: str, pii_tokens: dict[str, str]) -> str:
    """Заменить повреждённые записи токенов на их оригиналы.

    Имена обходим от длинных к коротким: так PERSON_10 гарантированно не
    деградирует до PERSON_1 — сначала обрабатываются длинные имена (сортировка
    сама по себе защитная: совпадение короткого шаблона до закрывающей скобки
    всё равно сорвётся на лишних цифрах).
    """
    if not text or not pii_tokens or not any(c in text for c in _QUICK_ABORT_CHARS):
        return text
    for name in sorted(pii_tokens, key=len, reverse=True):
        original = pii_tokens[name]

        def _replace(match: re.Match, _original: str = original) -> str:
            # кавычки вокруг возвращаем как были, но без затесавшихся внутрь
            # обёртки пробелов: содержимое стало другой длины, и «`осква ->»`
            # смотрелся бы как битая разметка
            pre = (match.group("pre") or "").rstrip()
            post = (match.group("post") or "").lstrip()
            return f"{pre}{_original}{post}"

        text = _damaged_pattern(name).sub(_replace, text)
    return text


def unmask_canonical(text: str, pii_tokens: dict[str, str]) -> str:
    """Точный разворот канонических токенов — семантика штатного litellm.

    Скопировано из OPTIONAL_PresidioPIIMasking._unmask_pii_text (v1.108.0),
    включая fallback для токена, обрезанного max_tokens в конце текста:
    если хвост текста совпадает с началом токена достаточно длинно, хвост
    заменяется на оригинал. Поведение оставлено побайтно одинаковым, чтобы
    юнит-тесты и матрица не видели разницы со штатным путём.
    """
    for token, original in pii_tokens.items():
        if token in text:
            text = text.replace(token, original)
        else:
            min_overlap = min(20, len(token) // 2)
            for i in range(max(0, len(text) - len(token)), len(text)):
                sub = text[i:]
                if token.startswith(sub) and len(sub) >= min_overlap:
                    text = text[:i] + original
                    break
    return text


def count_unresolved_tokens(text: str, pii_tokens: dict[str, str]) -> int:
    """Число токеноподобных остатков, которые разворачивать некому.

    Считаем только записи семейств наших токенов: `<PERSON_1>` из постороннего
    кода в ответе (например, putStrLn-примеры) метрику не портит, но остаток
    замаскированных данных в любом написании — портит.
    """
    if not text or not pii_tokens or not any(c in text for c in _QUICK_ABORT_CHARS):
        return 0
    total = 0
    for entity in {_entity_of(name) for name in pii_tokens}:
        total += len(_family_pattern(entity).findall(text))
    return total


def normalize_and_unmask(text: str, pii_tokens: dict[str, str]) -> tuple[str, int]:
    """Полный путь: повреждённые -> канонические -> оригиналы; вернуть текст
    и счётчик неразвёрнутых остатков (`unresolved_tokens`).

    Порядок важен: сначала чиним повреждённые записи, потому что канонический
    replace всё равно бы их пропустил; counting — на финальном тексте, чтобы
    увидеть, что реально уйдёт клиенту.
    """
    if not text or not pii_tokens:
        return text or "", 0
    restored = restore_damaged_tokens(text, pii_tokens)
    result = unmask_canonical(restored, pii_tokens)
    return result, count_unresolved_tokens(result, pii_tokens)
