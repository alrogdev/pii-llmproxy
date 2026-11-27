"""Спан на закодированные блобы (base64/urlsafe/hex), внутри которых ПДн.

Зачем: строка base64 от лога или документа не матчится ни одним текстовым
шаблоном, а NER на «случайном» латинском шуме даёт либо мусорный спан
(несколько случайных символов как PERSON), либо ничего — и ПДн уходит
провайдеру незамеченным. Вместо распознавания прямо в шуме мы декодируем
кандидат и прогоняем через штатный движок: если там найдено хотя бы одна
сущность — возвращаем один спан ENCODED_BLOB на всю строку, и LiteLLM
маскирует её целиком.

Почему без рекурсии: раскодированный текст анализируется внутренним
AnalyzerEngine без HTTP, и второй поиск блобов внутри него не запускается.
Дважды закодированные вложения не крутятся в цикле — у поиска нет
самовызова, стоимость ограничена лимитами ниже.
"""

import base64
import re

from presidio_analyzer import RecognizerResult

# base64, base64url и hex живут в одном алфавитном классе: A-Z a-z 0-9
# плюс /+_= (std) и -_ (urlsafe). Границей блоба служит любой символ
# вне класса (перевод строки, кавычка, точка и т.п.).
_BLOB_RE = re.compile(r"[A-Za-z0-9+/=_-]{64,}")
_HEX_RE = re.compile(r"[0-9A-Fa-f]+")

# Бло́б больше мегабайта — почти наверняка файл/вложение, а не вставка из
# лога; декодировать и гонять по нему NER слишком дорого.
MAX_BLOB_CHARS = 1_000_000
# NER на сотнях килобайт текста измеряется секундами. Для крупных блобов
# анализируем только начало: полная маскировка всего блоба сохраняется,
# а вероятность ПДн в хвосте файла ниже, чем задержка запроса.
MAX_DECODED_ANALYZE_CHARS = 100_000
# Десять декодирований на запрос; для легитимных промптов с массивами
# uuid-хешей этого хватает, а добавленная задержка ограничена.
MAX_BLOBS_PER_REQUEST = 10
SCORE = 0.9


class BlobBudget:
    """Счётчик декодирований на один HTTP-запрос (см. MAX_BLOBS_PER_REQUEST)."""

    def __init__(self, limit: int = MAX_BLOBS_PER_REQUEST) -> None:
        self.remaining = limit


def _decode(blob: str):
    """Декодировать кандидата (hex/base64/base64url) или вернуть None.

    None — значит «блоб ни на что не декодировался», и маскировать его
    нельзя: обычные хеши, картинки, массивы uuid должны проходить мимо.
    """
    if len(blob) > MAX_BLOB_CHARS:
        return None

    raw = None
    # hex: чётная длина и только 16-ричные цифры.
    if len(blob) % 2 == 0 and _HEX_RE.fullmatch(blob):
        raw = bytes.fromhex(blob)
    if raw is None:
        # std и urlsafe берём одной заменой: '-' и '_' вне std-алфавита,
        # b64decode с validate=True не примет их без приведения.
        mapped = blob.replace("-", "+").replace("_", "/")
        # Выравниваем до границы 4 — base64 часто пишут без хвостового '='.
        padded = mapped + "=" * (-len(mapped) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except ValueError:
            # Строка могла прилегнуть к соседнему тексту: пробуем только
            # целые 4-символьные блоки, хвост отбрасываем.
            try:
                raw = base64.b64decode(mapped[: len(mapped) // 4 * 4], validate=True)
            except ValueError:
                return None

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        # Не текст (картинка, архив, ключ) — строкой ПДн в промпт его не
        # вставят, а NER на бинарном шуме может выдать мусор.
        return None
    printable = sum(c.isprintable() or c in "\n\r\t" for c in text)
    if printable < 0.9 * len(text):
        # «Почти utf-8», но с управляющим мусором — бинарник, пропускаем.
        return None
    return text


def find_blob_spans(text, engine, language, entities, budget=None):
    """Найти блобы с ПДн внутри и вернуть спаны ENCODED_BLOB на них целиком.

    engine — внутренний AnalyzerEngine (без HTTP), language/entities — те же,
    что в основном запросе. budget ограничивает число декодирований на
    запрос; спан ставится только если декод дал хотя бы одну сущность.
    """
    if not text:
        return []
    spans = []
    for match in _BLOB_RE.finditer(text):
        if budget is not None and budget.remaining <= 0:
            break
        decoded = _decode(match.group())
        if decoded is None:
            continue
        if len(decoded) > MAX_DECODED_ANALYZE_CHARS:
            # Про MAX_DECODED_ANALYZE_CHARS: длинное начало дешевле,
            # маскировка целого блоба от сокращения анализа не меняется.
            decoded = decoded[:MAX_DECODED_ANALYZE_CHARS]
        try:
            found = engine.analyze(
                text=decoded,
                language=language,
                entities=list(entities) if entities else None,
            )
        except Exception:
            # Сбой на раскодированном куске не должен ронять весь запрос.
            continue
        if not found:
            continue
        if budget is not None:
            budget.remaining -= 1
        spans.append(
            RecognizerResult(
                entity_type="ENCODED_BLOB",
                start=match.start(),
                end=match.end(),
                score=SCORE,
            )
        )
    return spans
