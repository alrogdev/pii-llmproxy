#!/usr/bin/env python3
"""Бенчмарк анализатора на публичном датасете hivetrace/pii-bench.

Зачем: наша матрица (62 кейса) проверяет «что маскируем», но не даёт оценки
полноты (recall) на независимом наборе. pii-bench — 1810 примеров, 13 типов,
готовые span-разметки — позволяет посчитать честные precision/recall/F1.

Методика:
- скачаем датасет через JSON-API HuggingFace (datasets-server), без зависимостей
  вида pyarrow — внутри контейнера их нет, а parquet парсить нечем;
- каждый текст отправляем в /analyze (язык ru, весь набор поддерживаемых
  сущностей — фильтрация «только релевантные» была бы подгонкой), затем
  маппим типы датасета в наши (см. TYPE_MAP);
- спан-метрика: TP = предсказанный спан точно совпал с золотым (start, end
  и маппированный тип). Границы строгие — так требует авторская карточка
  датасета (их ADDRESS размечен одним спаном, и «гранулярность» без
  агрегации оценивать нельзя);
- типы без распознавателя у нас (CVC, TOKEN) в маппинг не входят:
  у нас просто нет детектора, приписывать чужой тип — завышение. KPP
  с 2026-11-28 маппируется: появился контекстный распознаватель KppRecognizer
  (маскирует 9-символьный код только при слове «КПП» рядом).

Запуск (в контейнере litellm, откуда доступен presidio-analyzer):
  docker cp presidio/tests/benchmark_pii.py litellm-litellm-1:/tmp/ && \
    docker exec litellm-litellm-1 python /tmp/benchmark_pii.py

Переменные окружения: ANALYZER_URL (по умолчанию http://presidio-analyzer:3000),
PII_BENCH_CACHE (куда кэшировать датасет, /tmp/pii-bench-cache.json),
LIMIT (прогнать первые N примеров — быстрый smoke, 0 = все).
"""

import concurrent.futures
import json
import os
import time
import urllib.error
import urllib.request
from collections import defaultdict

ANALYZER = os.environ.get("ANALYZER_URL", "http://presidio-analyzer:3000")
CACHE = os.environ.get("PII_BENCH_CACHE", "/tmp/pii-bench-cache.json")
LIMIT = int(os.environ.get("LIMIT", "0"))

DATASET = "hivetrace/pii-bench"
ROWS_API = "https://datasets-server.huggingface.co/rows"

# Маппинг типов датасета -> наши типы. Почему так: NER ru_pii отдаёт
# NAME->PERSON и ADDRESS->LOCATION, русские распознаватели — суффикс _RF/_RU.
# CVC/TOKEN не маппим: распознавателей нет (у TOKEN есть SECRET_TOKEN/
# API_KEY, но они под конкретные форматы JWT/AWS/GitHub, случайный hex-код
# восстановления они не ловят — приписывать просадку чужому типу нельзя).
# KPP маппируем с появлением KppRecognizer (контекстный, см. extra_recognizers.py).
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
# Типы, которые считаем при расчёте overall (предсказанные — только они; предсказания
# типов вне датасетовой таксономии (секреты, ENCODED_BLOB, IP) — FP не считаем:
# бенчмарк оценивает детекцию 13 конкретных типов, а не полноту guardrail'а).
_EVAL_TYPES = set(TYPE_MAP.values())

# Полный список сущностей для запроса: просить всё, что есть, — иначе
# «наша цифра» была бы оценкой отфильтрованного конфига, а не анализатора.
ALL_ENTITIES = [
    "PERSON", "LOCATION", "EMAIL_ADDRESS", "CREDIT_CARD", "IP_ADDRESS",
    "INN_RU", "SNILS", "OGRN", "OGRNIP", "PASSPORT_RF", "PHONE_RF",
    "BANK_ACCOUNT_RF", "KPP", "ORGANIZATION", "API_KEY", "SECRET_TOKEN",
    "DB_DSN", "PRIVATE_KEY", "ENCODED_BLOB",
]


def http_json(url: str, payload=None, tries: int = 3, timeout: int = 120):
    """GET/POST c ретраями: HF API и анализатор по сети иногда дают транзиентные сбои."""
    last = None
    for attempt in range(tries):
        try:
            if payload is None:
                req = urllib.request.Request(url)
            else:
                req = urllib.request.Request(
                    url,
                    data=json.dumps(payload).encode(),
                    headers={"Content-Type": "application/json"},
                )
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode())
        except Exception as e:  # noqa: BLE001 — любое исключение = retry
            last = e
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"запрос {url} не удался за {tries} попыток: {last}")


def load_dataset():
    """Скачать hivetrace/pii-bench (2 сплита) в кэш; повторный запуск — без сети."""
    if os.path.exists(CACHE):
        with open(CACHE, encoding="utf-8") as f:
            return json.load(f)

    rows = []
    for split in ("entity", "domain"):
        offset, total = 0, None
        while total is None or offset < total:
            d = http_json(
                f"{ROWS_API}?dataset={DATASET}&config=default&split={split}"
                f"&offset={offset}&length=100"
            )
            total = d["num_rows_total"]
            for r in d["rows"]:
                rows.append({"split": split, **r["row"]})
            offset += 100
    with open(CACHE, "w", encoding="utf-8") as f:
        json.dump(rows, f, ensure_ascii=False)
    return rows


def analyze(text: str):
    res = http_json(
        f"{ANALYZER}/analyze",
        {"text": text, "language": "ru", "entities": ALL_ENTITIES},
    )
    # Прогнозы уже в нашей таксономии (PERSON/LOCATION/...), отбираем только типы,
    # у которых есть соответствие в датасете (см. _EVAL_TYPES). Предсказания типов
    # вне датасетовой таксономии (секреты, ENCODED_BLOB, IP) не фигурируют:
    # бенчмарк меряет детекцию 13 конкретных типов pii-bench, а не полноту guardrail.
    preds = {
        (r["start"], r["end"], r["entity_type"]): r["score"]
        for r in res
        if r["entity_type"] in _EVAL_TYPES
    }
    return sorted(preds)  # список (start, end, наш_тип)


def gold_spans(row):
    return sorted(
        (e["start"], e["end"], TYPE_MAP[e["type"]])
        for e in row["entities"] if e["type"] in TYPE_MAP
    )


def prf(tp: int, fp: int, fn: int):
    p = tp / (tp + fp) if tp + fp else float("nan")
    r = tp / (tp + fn) if tp + fn else float("nan")
    f1 = 2 * p * r / (p + r) if p + r > 0 and p == p and r == r else float("nan")
    return p, r, f1


def fmt(x: float) -> str:
    return "—" if x != x else f"{x * 100:.1f}"


def main() -> None:
    rows = load_dataset()
    if LIMIT:
        rows = rows[:LIMIT]
    print(f"примеров: {len(rows)} (полный датасет 1810), анализатор: {ANALYZER}")

    # cчётчики: по типам (маппируемым), overall по 11 маппируемым и по всем 13
    # (неподдерживаемые CVC/TOKEN в full13 дают только FN), и по сплитам
    stats = {
        ("type", t): {"tp": 0, "fp": 0, "fn": 0} for t in TYPE_MAP
    }
    for key in (("overall", "mapped"), ("overall", "full13")):
        stats[key] = {"tp": 0, "fp": 0, "fn": 0}
    per_split = {s: {"tp": 0, "fp": 0, "fn": 0} for s in ("entity", "domain")}
    misses = defaultdict(int)      # тип -> сколько золотых спанов не нашли
    miss_examples = defaultdict(list)
    fps = defaultdict(int)         # тип -> сколько лишних спанов предсказали
    fp_examples = defaultdict(list)

    t0 = time.time()

    def run(row):
        preds = analyze(row["text"])
        gold = gold_spans(row)
        return row, set(preds), set(gold)

    # Оценка параллельная: анализ одного текста — HTTP-запрос, узким местом
    # будет не CPU, а сеть, 8 потоков ускоряют прогон ~6x без особых нагрузок.
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for i, (row, pset, gset) in enumerate(pool.map(run, rows)):
            split = row["split"]
            tpset = pset & gset
            tp_all = len(tpset)
            # по каждому маппируемому типу датасета — независимые TP/FP/FN
            for bench_t, ours_t in TYPE_MAP.items():
                g_t = {s for s in gset if s[2] == ours_t}
                p_t = {s for s in pset if s[2] == ours_t}
                st = stats[("type", bench_t)]
                st["tp"] += len(g_t & p_t)
                st["fp"] += len(p_t - g_t)
                st["fn"] += len(g_t - p_t)
                for s in g_t - p_t:
                    misses[bench_t] += 1
                    if len(miss_examples[bench_t]) < 5:
                        miss_examples[bench_t].append(
                            {"text": row["text"][:160], "gold": s}
                        )
                for s in p_t - g_t:
                    # FP в нашей таксономии (тип = наш, поэтому показываем наш тип)
                    fps[ours_t] += 1
                    if len(fp_examples[ours_t]) < 5:
                        fp_examples[ours_t].append({"text": row["text"][:160], "pred": s})
            # overall по маппируемым: предсказания оценённых типов против их золота
            n_gold_mapped = sum(1 for e in row["entities"] if e["type"] in TYPE_MAP)
            key_all = stats[("overall", "mapped")]
            key_all["tp"] += tp_all
            key_all["fp"] += len(pset) - tp_all
            key_all["fn"] += n_gold_mapped - tp_all
            # full13: неподдерживаемые типы не можем предсказать — все их золотые
            # спаны идут в FN, а FP те же (оцениваем только ту таксономию)
            key13 = stats[("overall", "full13")]
            key13["tp"] += tp_all
            key13["fp"] += len(pset) - tp_all
            key13["fn"] += len(row["entities"]) - tp_all
            for s_key in (per_split[split],):
                s_key["tp"] += tp_all
                s_key["fp"] += len(pset) - tp_all
                s_key["fn"] += n_gold_mapped - tp_all
            if (i + 1) % 200 == 0:
                print(f"  … {i + 1}/{len(rows)}, {time.time() - t0:.0f}с")

    print(f"\n=== pii-bench, спаны строго по границам и типу, {time.time() - t0:.0f}с ===\n")
    print(f"{'тип датасета':18s} {'gold':>6s} {'P':>7s} {'R':>7s} {'F1':>7s} {'TP':>6s} {'FP':>6s} {'FN':>6s}")
    for bench_t, ours_t in TYPE_MAP.items():
        s = stats[("type", bench_t)]
        p, r, f1 = prf(s["tp"], s["fp"], s["fn"])
        gold_n = s["tp"] + s["fn"]
        print(
            f"{bench_t:18s} {gold_n:6d} {fmt(p):>7s} {fmt(r):>7s} {fmt(f1):>7s}"
            f" {s['tp']:6d} {s['fp']:6d} {s['fn']:6d}"
        )
    print("-" * 70)
    for key, label in ((("overall", "mapped"), "ИТОГО (11 маппир. типов)"), (("overall", "full13"), "ИТОГО (все 13 типов)")):
        s = stats[key]
        p, r, f1 = prf(s["tp"], s["fp"], s["fn"])
        print(f"{label:26s} {fmt(p):>7s} {fmt(r):>7s} {fmt(f1):>7s}  (TP={s['tp']} FP={s['fp']} FN={s['fn']})")
    # macro-F1 по 11 маппируемым: средняя по типам без учёта поддержки —
    # pii-bench в карточке советует NAME/ADDRESS смотреть отдельно от regex-типов
    f1s = [
        prf(stats[("type", t)]["tp"], stats[("type", t)]["fp"], stats[("type", t)]["fn"])[2]
        for t in TYPE_MAP
    ]
    f1s = [x for x in f1s if x == x]
    macro = fmt(sum(f1s) / len(f1s)) if f1s else "—"
    print(f"macro-F1 (по 11 маппируемым типам): {macro}")
    print()
    for split, s in per_split.items():
        p, r, f1 = prf(s["tp"], s["fp"], s["fn"])
        print(f"сплит {split:7s} P={fmt(p)} R={fmt(r)} F1={fmt(f1)} (TP={s['tp']} FP={s['fp']} FN={s['fn']})")

    # Куда проседаем: топ промахов и ложных срабатываний с примерами
    print("\nПромахи по типам (FN, наш тип):")
    for t in sorted(miss_examples, key=lambda x: -misses[x]):
        print(f"  {t}: {misses[t]}")
        for ex in miss_examples[t][:2]:
            print(f"    gold={ex['gold']} text={ex['text']!r}")
    print("\nЛожные срабатывания по типам (FP, наш тип):")
    for t in sorted(fp_examples, key=lambda x: -fps[x]):
        print(f"  {t}: {fps[t]}")
        for ex in fp_examples[t][:3]:
            print(f"    pred={ex['pred']} text={ex['text']!r}")


if __name__ == "__main__":
    main()
