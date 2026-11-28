#!/usr/bin/env python3
"""Сбор кандидатов для tiny2-фильтра спанов PERSON/LOCATION (исследование P1).

Зачем: у нашего анализатора на pii-bench NAME F1 88.3 при R 97.8 — провал в
precision («ул. Гагарина 78» -> PERSON). Гипотеза P1: бинарный фильтр на
cointegrated/rubert-tiny2 повысит NAME F1. Для его обучения нужны сами
кандидаты анализатора: прогоняем /analyze на сплите `entity` датасета
hivetrace/pii-bench (910 примеров), все предсказанные спаны PERSON/LOCATION
размечаем по золоту: точное совпадение (start, end, тип) -> класс 1, иначе 0.
Заодно сохраняем полные предсказания обоих сплитов — они же нужны для
оценки фильтра на `domain` без второго прогона анализатора.

Методика /analyze и маппинг типов — те же, что в benchmark_pii.py (строгая
спановая метрика, TYPE_MAP датасет->наша таксономия). Разница только в том,
что candidatos сохраняем построчно, а не сводим в P/R/F1.

Запуск (в контейнере litellm, откуда доступен presidio-analyzer):
  docker cp research/benchmarks/tiny2_collect.py litellm-litellm-1:/tmp/ && \
  docker exec litellm-litellm-1 python /tmp/tiny2_collect.py
Результат: /tmp/tiny2_predictions.json -> docker cp обратно в research/benchmarks/.

Переменные окружения: ANALYZER_URL (по умолчанию http://presidio-analyzer:3000),
PII_BENCH_CACHE (кэш датасета benchmark_pii.py, /tmp/pii-bench-cache.json),
OUT (куда писать результат, /tmp/tiny2_predictions.json).
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

ANALYZER = os.environ.get("ANALYZER_URL", "http://presidio-analyzer:3000")
CACHE = os.environ.get("PII_BENCH_CACHE", "/tmp/pii-bench-cache.json")
OUT = os.environ.get("OUT", "/tmp/tiny2_predictions.json")

# Маппинг и список сущностей повторяют benchmark_pii.py — иначе метрики
# несравнимы. Единственное отличие: WORK_TYPES — типы, которые фильтр оценивает.
TYPE_MAP = {
    "NAME": "PERSON",
    "ADDRESS": "LOCATION",
    "PHONE_NUMBER": "PHONE_RF",
    "EMAIL": "EMAIL_ADDRESS",
    "INN": "INN_RU",
    "SNILS": "SNILS",
    "OGRN": "OGRN",
    "OGRNIP": "OGRNIP",
    "PASSPORT_NUMBER": "PASSPORT_RF",
    "BANK_CARD_NUMBER": "CREDIT_CARD",
    "KPP": "KPP",
}
_EVAL_TYPES = set(TYPE_MAP.values())

ALL_ENTITIES = [
    "PERSON", "LOCATION", "EMAIL_ADDRESS", "CREDIT_CARD", "IP_ADDRESS",
    "INN_RU", "SNILS", "OGRN", "OGRNIP", "PASSPORT_RF", "PHONE_RF",
    "BANK_ACCOUNT_RF", "KPP", "ORGANIZATION", "API_KEY", "SECRET_TOKEN",
    "DB_DSN", "PRIVATE_KEY", "ENCODED_BLOB",
]


def http_json(url: str, payload=None, tries: int = 3, timeout: int = 120):
    last = None
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url)
            if payload is not None:
                req = urllib.request.Request(
                    url,
                    data=json.dumps(payload).encode(),
                    headers={"Content-Type": "application/json"},
                )
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode())
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"запрос {url} не удался за {tries} попыток: {last}")


def load_dataset():
    if not os.path.exists(CACHE):
        raise FileNotFoundError(
            f"{CACHE}:нет кэша, сначала прогони benchmark_pii.py (он кэширует датасет)"
        )
    with open(CACHE, encoding="utf-8") as f:
        return json.load(f)


def analyze(text: str):
    res = http_json(
        f"{ANALYZER}/analyze",
        {"text": text, "language": "ru", "entities": ALL_ENTITIES},
    )
    return sorted(
        (r["start"], r["end"], r["entity_type"], round(float(r["score"]), 4))
        for r in res
        if r["entity_type"] in _EVAL_TYPES
    )


def gold_spans(row):
    return sorted(
        (e["start"], e["end"], TYPE_MAP[e["type"]])
        for e in row["entities"] if e["type"] in TYPE_MAP
    )


def main() -> None:
    rows = load_dataset()
    print(f"датасет: {len(rows)} примеров (1810), анализатор: {ANALYZER}")

    # Сплиты обязаны быть непересекающимися по id примера — иначе оценка на
    # domain видит train-примеры (утверждение в отчёте §3 должно проверяться).
    split_ids = defaultdict(set)
    for r in rows:
        split_ids[r["split"]].add(r["id"])
    overlap = split_ids["entity"] & split_ids["domain"]
    print(
        f"  id сплитов: entity {len(split_ids['entity'])}, "
        f"domain {len(split_ids['domain'])}, пересечение {len(overlap)}"
    )
    if overlap:
        sys.exit(f"утечка: {len(overlap)} общих id между entity и domain")

    out_rows = []
    errors = 0
    t0 = time.time()

    def run(row):
        try:
            return row, analyze(row["text"]), None
        except Exception as e:  # noqa: BLE001
            return row, None, f"{row['id']}: {e}"

    with ThreadPoolExecutor(max_workers=8) as pool:
        for i, (row, preds, err) in enumerate(pool.map(run, rows)):
            if err is not None:
                errors += 1
                print(f"  ! {err}", flush=True)
                continue
            assert preds is not None
            out_rows.append({
                "split": row["split"],
                "id": row["id"],
                "text": row["text"],
                "gold": gold_spans(row),
                "preds": [list(p) for p in preds],
            })
            if (i + 1) % 200 == 0:
                print(f"  {i + 1}/{len(rows)}, {time.time() - t0:.0f} с", flush=True)

    # Кандидаты для обучения: оба сплита, PERSON/LOCATION,
    # label = точное совпадение с золотым PERSON/LOCATION.
    candidates = []
    for r in out_rows:
        gold_pl = {(p[0], p[1]) for p in r["gold"] if p[2] in ("PERSON", "LOCATION")}
        for start, end, etype, score in r["preds"]:
            if etype in ("PERSON", "LOCATION"):
                candidates.append({
                    "split": r["split"],
                    "id": r["id"],
                    "text": r["text"],
                    "start": start,
                    "end": end,
                    "type": etype,
                    "score": score,
                    "label": int((start, end) in gold_pl),
                })

    result = {
        "_about": (
            "Прогон анализатора (см. поле analyzer_image) на hivetrace/pii-bench, "
            "обоих сплитов, полные предсказания PERSON/LOCATION + кандидаты для "
            "tiny2-фильтра. Методика benchmark_pii.py, TYPE_MAP тот же."
        ),
        "dataset": "hivetrace/pii-bench",
        "analyzer_image": os.environ.get("ANALYZER_IMAGE", "unknown"),
        "collected_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
        "split_ids": {s: len(v) for s, v in split_ids.items()},
        "split_id_overlap": len(overlap),
        "errors": errors,
        "rows": out_rows,
        "candidate_stats": {
            "n": len(candidates),
            "by_split": dict(defaultdict(
                int, {s: sum(1 for c in candidates if c["split"] == s)
                      for s in ("entity", "domain")})),
            "pos": sum(c["label"] for c in candidates),
            "neg": sum(1 - c["label"] for c in candidates),
        },
    }
    result["candidate_stats"]["by_split"] = dict(
        result["candidate_stats"]["by_split"])
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False)
    n_entity = sum(1 for c in candidates if c["split"] == "entity")
    print(
        f"готово: {len(out_rows)} строк, кандидатов {len(candidates)} "
        f"(entity {n_entity}, domain {len(candidates) - n_entity}), "
        f"pos {result['candidate_stats']['pos']}, "
        f"neg {result['candidate_stats']['neg']}, "
        f"errors {errors}, {time.time() - t0:.0f} с"
    )
    if errors:
        sys.exit(1)


if __name__ == "__main__":
    main()
