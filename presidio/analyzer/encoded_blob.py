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
import logging
import re

from presidio_analyzer import EntityRecognizer, RecognizerResult

_LOGGER = logging.getLogger(__name__)

# base64, base64url и hex живут в одном алфавитном классе: A-Z a-z 0-9
# плюс /+_= (std) и -_ (urlsafe). Границей блоба служит любой символ
# вне класса (перевод строки, кавычка, точка и т.п.).
_BLOB_RE = re.compile(r"[A-Za-z0-9+/=_-]{64,}")
_HEX_RE = re.compile(r"[0-9A-Fa-f]+")

# Публичное имя для шумового гейта (noise_guard.py): «кандидат-блоб» должен
# определяться одним алфавитом в одном месте. Своя регулярка в гейте разошлась
# бы с детектором при первой правке алфавита — и тогда гейт либо пропускал бы
# блоб, либо срезал открытый текст.
BLOB_RE = _BLOB_RE

# Тип спана. Он же — единственный «сущностный» идентификатор модуля: своего
# распознавателя у типа нет, спаны ставит пост-обработка ниже, а в реестре
# он живёт пустой заглушкой (см. EncodedBlobRecognizer) только чтобы presidio
# не падал и не ругался на неизвестный тип.
BLOB_ENTITY = "ENCODED_BLOB"

# Бло́б больше мегабайта — почти наверняка файл/вложение, а не вставка из
# лога; декодировать и гонять по нему NER слишком дорого.
MAX_BLOB_CHARS = 1_000_000
# NER на сотнях килобайт текста измеряется секундами. Для крупных блобов
# анализируем только начало: полная маскировка всего блоба сохраняется,
# а вероятность ПДн в хвосте файла ниже, чем задержка запроса.
MAX_DECODED_ANALYZE_CHARS = 100_000
# Десять NER-проходов на запрос; для легитимных промптов с массивами
# uuid-хешей этого хватает, а добавленная задержка ограничена.
MAX_BLOBS_PER_REQUEST = 10
SCORE = 0.9


class BlobBudget:
    """Счётчик NER-проходов по раскодированным блобам на один HTTP-запрос.

    Считаем именно проходы, а не «блобы с ПДн»: бюджет существует ради
    латентности, а платим мы за analyze по раскодированному тексту (до
    100 000 символов), а не за сам base64-decode, который стоит микросекунды.
    Поэтому единица списывается после успешного декода и до analyze — иначе
    промпт из N «чистых» блобов (декод есть, ПДн нет) давал бы N полных
    NER-проходов при любом лимите.
    """

    def __init__(self, limit: int = MAX_BLOBS_PER_REQUEST) -> None:
        self.limit = limit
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


def _analyze_entities(entities):
    """Список сущностей для внутреннего analyze без самого ENCODED_BLOB.

    У ENCODED_BLOB нет и не должно быть распознавателя: спан ставит эта
    пост-обработка. Если передать тип движку, registry пишет WARNING
    «Entity ENCODED_BLOB doesn't have the corresponding recognizer» на
    каждый блоб, а если тип остался единственным — бросает ValueError
    «No matching recognizers», и запрос падает 500 (шлюз с fail_open:true
    тогда пропускает промпт вообще без маскировки).

    Пустой после фильтра список означает «искать любые ПДн»: именно это и
    нужно, когда клиент запросил только ENCODED_BLOB — решаем, прячет ли
    блоб ПДн, по полному набору распознавателей.
    """
    if not entities:
        return None
    return [entity for entity in entities if entity != BLOB_ENTITY] or None


def find_blob_spans(text, engine, language, entities, budget=None):
    """Найти блобы с ПДн внутри и вернуть спаны ENCODED_BLOB на них целиком.

    engine — внутренний AnalyzerEngine (без HTTP), language/entities — те же,
    что в основном запросе. budget ограничивает число NER-проходов на
    запрос; спан ставится только если декод дал хотя бы одну сущность.
    """
    if not text:
        return []
    spans = []
    # Список матчей нужен целиком, чтобы при исчерпании бюджета сказать в
    # лог, сколько блобов осталось непроверенными: иначе блобы №11+ молча
    # не маскируются, и в эксплуатации это не видно.
    matches = list(_BLOB_RE.finditer(text))
    for position, match in enumerate(matches):
        if budget is not None and budget.remaining <= 0:
            _LOGGER.warning(
                "ENCODED_BLOB: decode budget %d per request exhausted, "
                "%d blob(s) not checked",
                budget.limit,
                len(matches) - position,
            )
            break
        decoded = _decode(match.group())
        if decoded is None:
            # Хеши, uuid, картинки, архивы: декода в текст нет, NER не будет,
            # бюджет не тратим.
            continue
        if budget is not None:
            budget.remaining -= 1
        if len(decoded) > MAX_DECODED_ANALYZE_CHARS:
            # Про MAX_DECODED_ANALYZE_CHARS: длинное начало дешевле,
            # маскировка целого блоба от сокращения анализа не меняется.
            decoded = decoded[:MAX_DECODED_ANALYZE_CHARS]
        try:
            found = engine.analyze(
                text=decoded,
                language=language,
                entities=_analyze_entities(entities),
            )
        except Exception:
            # Сбой на раскодированном куске не должен ронять весь запрос.
            continue
        if not found:
            continue
        spans.append(
            RecognizerResult(
                entity_type=BLOB_ENTITY,
                start=match.start(),
                end=match.end(),
                score=SCORE,
            )
        )
    return spans


class EncodedBlobRecognizer(EntityRecognizer):
    """Пустая заглушка типа ENCODED_BLOB в реестре распознавателей.

    Спаны ставит find_blob_spans, а не этот класс, — analyze всегда пуст.
    Заглушка нужна ради API presidio, который считает сущность существующей
    только если на неё есть распознаватель в языке запроса: без неё запрос
    с entities=["ENCODED_BLOB"] падает ValueError «No matching recognizers»
    (HTTP 500), а любой другой запрос с этим типом в списке пишет WARNING
    на каждый блоб. С заглушкой тип ведёт себя как остальные: ищется, но
    находится только пост-обработкой.
    """

    def __init__(self, language: str = "ru") -> None:
        super().__init__(
            supported_entities=[BLOB_ENTITY],
            supported_language=language,
            name="EncodedBlobRecognizer",
        )

    def load(self) -> None:
        """Ассетов нет: распознавание делает find_blob_spans по тексту."""

    def analyze(self, text, entities, nlp_artifacts=None):
        return []


def get_blob_recognizers(languages=("ru",)):
    """Заглушки ENCODED_BLOB по языкам запроса (сейчас поддерживается ru)."""
    return [EncodedBlobRecognizer(language=language) for language in languages]
