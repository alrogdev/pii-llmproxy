#!/usr/bin/env python3
"""Пробник бюджета декодирований и фильтра ENCODED_BLOB (без HTTP и модели).

Запуск внутри контейнера анализатора (там же, где лежит encoded_blob.py):
  docker cp blob_budget_probe.py litellm-presidio-analyzer-1:/tmp/ && \
  docker exec litellm-presidio-analyzer-1 python /tmp/blob_budget_probe.py

Зачем отдельный пробник: матрица (`test_matrix.py`) проверяет результат —
какие спаны вернулись, — но не стоимость. Бюджет «10 декодирований на
запрос» исторически списывался только на блобы с ПДн, и промпт из 30
«чистых» блобов давал 30 полных NER-проходов при любом лимите: матрица
такое не ловит, потому что спанов в обоих случаях ноль. Здесь движок
подменён стабом, который считает вызовы analyze, — это и есть метрика.
"""

import base64
import logging
import sys

sys.path.insert(0, "/app")
import encoded_blob  # noqa: E402


class StubEngine:
    """Считает NER-проходы и запоминает, с какими entities их позвали."""

    def __init__(self, hits=False):
        self.calls = 0
        self.entities_seen = []
        self.hits = hits

    def analyze(self, text, language, entities=None):
        self.calls += 1
        self.entities_seen.append(entities)
        if self.hits:
            return [encoded_blob.RecognizerResult("PERSON", 0, 5, 0.85)]
        return []


def clean_blob(i):
    return base64.b64encode(
        f"строка лога номер {i}: всё хорошо, ничего личного".encode()
    ).decode()


def pii_blob(i):
    text = f"Клиент Иванов Иван Иванович, ИНН 770708389{i % 10}, тел +7 495 000-00-{i % 100:02d}"
    return base64.b64encode(text.encode()).decode()


def check(label, text, hits, limit, entities):
    engine = StubEngine(hits=hits)
    budget = encoded_blob.BlobBudget(limit)
    spans = encoded_blob.find_blob_spans(text, engine, "ru", entities, budget)
    print(f"{label}: analyze={engine.calls} spans={len(spans)} "
          f"remaining={budget.remaining} entities={set(map(str, engine.entities_seen))}")
    return engine, budget, spans


records = []


class Capture(logging.Handler):
    def emit(self, record):
        records.append(record.getMessage())


logger = logging.getLogger("encoded_blob")
logger.addHandler(Capture())
logger.setLevel(logging.WARNING)

fails = []

# 1. Тридцать «чистых» блобов при бюджете 2: ровно 2 NER-прохода.
engine, budget, spans = check(
    "30 clean blobs, budget=2", "\n".join(clean_blob(i) for i in range(30)),
    False, 2, ["PERSON", "ENCODED_BLOB"],
)
if engine.calls != 2 or spans:
    fails.append("бюджет не тратится на «чистые» блобы")

# 2. Тридцать блобов с ПДн при дефолтном бюджете 10: 10 спанов, 10 проходов.
engine, budget, spans = check(
    "30 PII blobs, budget=10", "\n".join(pii_blob(i) for i in range(30)),
    True, 10, None,
)
if engine.calls != 10 or len(spans) != 10:
    fails.append("бюджет не ограничивает NER на блобах с ПДн")

# 3. Хеши декодируются в бинарник — NER по ним не идёт, бюджет не тратится.
hashes = "\n".join(f"{i:064x}" for i in range(30))
engine, budget, spans = check(
    "30 hashes + 1 PII blob, budget=1", hashes + "\n" + pii_blob(1),
    True, 1, None,
)
if engine.calls != 1:
    fails.append("хеши съедают бюджет")

# 4. ENCODED_BLOB не уходит во внутренний analyze: у типа нет распознавателя
#    (иначе WARNING на каждый блоб и ValueError при единственном типе).
engine = StubEngine(hits=True)
encoded_blob.find_blob_spans(pii_blob(1), engine, "ru", ["ENCODED_BLOB"], None)
if engine.entities_seen != [None]:
    fails.append("ENCODED_BLOB не отфильтрован из entities")
engine = StubEngine(hits=True)
encoded_blob.find_blob_spans(pii_blob(1), engine, "ru", ["PERSON", "ENCODED_BLOB"], None)
if engine.entities_seen != [["PERSON"]]:
    fails.append("ENCODED_BLOB не отфильтрован из смешанного списка")

# 5. Исчерпание бюджета видно в логе, с числом непроверенных блобов.
encoded_blob.find_blob_spans(
    "\n".join(pii_blob(i) for i in range(15)), StubEngine(hits=True),
    "ru", None, encoded_blob.BlobBudget(10),
)
if not any("decode budget 10 per request exhausted, 5 blob(s)" in r for r in records):
    fails.append(f"нет WARNING об исчерпании бюджета: {records}")

# 6. Заглушка типа в реестре ничего не находит и поддерживает только свой тип.
recognizer = encoded_blob.get_blob_recognizers()[0]
if (recognizer.supported_entities != ["ENCODED_BLOB"]
        or recognizer.analyze("Иванов Пётр", ["ENCODED_BLOB"]) != []):
    fails.append("заглушка ENCODED_BLOB ведёт себя не как no-op")

print()
if fails:
    print("FAIL:", *fails, sep="\n  - ")
    sys.exit(1)
print("OK: 6/6 (бюджет на каждый декод, фильтр entities, лог, заглушка)")
