#!/usr/bin/env python3
"""L1: замер профилей детекции fast/balanced/max на hivetrace/pii-bench.

Зачем: ручка «скорость ↔ точность» (карточка t_b46e3625). Профили
переключаются полем `profile` в /analyze (см. presidio/analyzer/app.py);
этот скрипт измеряет для каждого профиля span-метрики (та же методика
«prediction точно совпал с золотом по start/end/типу», что и в
benchmark_pii.py — тот же срез датасета и тот же маппинг типов),
латентность на полном прогоне и долю запросов, ушедших в NER в balanced
(заголовок анализатора X-Ner-Invoked).

Запуск (внутри контейнера litellm, где доступен presidio-analyzer):
  docker cp research/benchmarks/profiles_benchmark.py litellm-litellm-1:/tmp/
  docker exec litellm-litellm-1 python /tmp/profiles_benchmark.py

Переменные: ANALYZER_URL (default http://presidio-analyzer:3000),
PII_BENCH_CACHE (default /tmp/pii-bench-cache.json), OUT (куда писать JSON).
"""

import concurrent.futures
import json
import os
import time
import urllib.request

ANALYZER = os.environ.get("ANALYZER_URL", "http://presidio-analyzer:3000")
CACHE = os.environ.get("PII_BENCH_CACHE", "/tmp/pii-bench-cache.json")
OUT = os.environ.get("OUT", "/tmp/profiles_result.json")
PROFILES = os.environ.get("PROFILES", "max,fast,balanced").split(",")

# Дальше — константы benchmark_pii.py (тот же срез и тот же маппинг).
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


def analyze_row(text: str, profile: str):
    """(текст, профиль) -> (preds, gold, latency, ner_invoked)."""
    payload = {"text": text, "language": "ru", "entities": ALL_ENTITIES}
    if profile != "max":
        payload["profile"] = profile
    req = urllib.request.Request(
        f"{ANALYZER}/analyze",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    started = time.monotonic()
    with urllib.request.urlopen(req, timeout=120) as r:
        body = json.loads(r.read().decode())
        headers = {k.lower(): v for k, v in r.headers.items()}
    latency = time.monotonic() - started
    preds = {
        (x["start"], x["end"], x["entity_type"])
        for x in body if x["entity_type"] in _EVAL_TYPES
    }
    return preds, latency, headers.get("x-ner-invoked") == "1"


def gold_spans(row):
    return {
        (e["start"], e["end"], TYPE_MAP[e["type"]])
        for e in row["entities"] if e["type"] in TYPE_MAP
    }


def prf(tp: int, fp: int, fn: int):
    p = tp / (tp + fp) if tp + fp else float("nan")
    r = tp / (tp + fn) if tp + fn else float("nan")
    f1 = 2 * p * r / (p + r) if p + r > 0 and p == p and r == r else float("nan")
    return {"precision": p, "recall": r, "f1": f1}


def percentile(sorted_values, q):
    if not sorted_values:
        return float("nan")
    idx = min(len(sorted_values) - 1, int(round(q / 100.0 * (len(sorted_values) - 1))))
    return sorted_values[idx]


def run_profile(rows, profile):
    per_type = {t: {"tp": 0, "fp": 0, "fn": 0} for t in TYPE_MAP}
    overall_mapped = {"tp": 0, "fp": 0, "fn": 0}
    full13 = {"tp": 0, "fp": 0, "fn": 0}
    latencies = []
    ner_count = 0
    per_split = {s: {"tp": 0, "fp": 0, "fn": 0} for s in ("entity", "domain")}
    missed_by_type = {}
    fp_by_type = {}

    def run(row):
        preds, latency, ner_used = analyze_row(row["text"], profile)
        return row, preds, latency, ner_used

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for row, preds, latency, ner_used in pool.map(run, rows):
            gold = gold_spans(row)
            latencies.append(latency)
            ner_count += bool(ner_used)
            tp_all = len(preds & gold)
            for bench_t, ours_t in TYPE_MAP.items():
                g_t = {s for s in gold if s[2] == ours_t}
                p_t = {s for s in preds if s[2] == ours_t}
                st = per_type[(bench_t)]
                st["tp"] += len(g_t & p_t)
                st["fp"] += len(p_t - g_t)
                st["fn"] += len(g_t - p_t)
                missed_by_type.setdefault(bench_t, 0)
                missed_by_type[bench_t] += len(g_t - p_t)
                fp_by_type.setdefault(ours_t, 0)
                fp_by_type[ours_t] += len(p_t - g_t)
            n_gold_mapped = len(gold)
            overall_mapped["tp"] += tp_all
            overall_mapped["fp"] += len(preds) - tp_all
            overall_mapped["fn"] += n_gold_mapped - tp_all
            # full13: CVC/TOKEN у нас без распознавателя — их gold висит FN
            n_gold_unmapped = sum(
                1 for e in row["entities"] if e["type"] not in TYPE_MAP
            )
            full13["tp"] += tp_all
            full13["fp"] += len(preds) - tp_all
            full13["fn"] += n_gold_unmapped
            per_split[row["split"]]["tp"] += tp_all
            per_split[row["split"]]["fp"] += len(preds) - tp_all
            per_split[row["split"]]["fn"] += n_gold_mapped - tp_all

    lat_sorted = sorted(latencies)
    result = {
        "per_type": {
            t: {**prf(s["tp"], s["fp"], s["fn"]), **s}
            for t, s in per_type.items()
        },
        "overall_mapped": {**prf(overall_mapped["tp"], overall_mapped["fp"], overall_mapped["fn"]), **overall_mapped},
        "full13": {**prf(full13["tp"], full13["fp"], full13["fn"]), **full13},
        "by_split": {
            s: {**prf(v["tp"], v["fp"], v["fn"]), **v} for s, v in per_split.items()
        },
        "latency": {
            "p50_s": percentile(lat_sorted, 50),
            "p95_s": percentile(lat_sorted, 95),
            "mean_s": sum(latencies) / len(latencies),
            "n": len(latencies),
        },
        "ner_share": ner_count / max(1, len(rows)),
        "missed_by_type": missed_by_type,
        "fp_by_type": fp_by_type,
    }
    return result


def main() -> None:
    with open(CACHE, encoding="utf-8") as f:
        rows = json.load(f)
    print(f"rows={len(rows)} analyzer={ANALYZER} profiles={PROFILES}")

    # прогрев: первые /analyze после старта двигателей — самые медленные
    for profile in PROFILES:
        analyze_row(rows[0]["text"][:200], profile)
        analyze_row(rows[0]["text"][:200], profile)

    out = {"profiles": {}, "rows": len(rows), "dataset": "hivetrace/pii-bench"}
    for profile in PROFILES:
        t0 = time.monotonic()
        out["profiles"][profile] = run_profile(rows, profile.strip())
        pr = out["profiles"][profile]
        print(
            f"профиль {profile}: {time.monotonic() - t0:.0f}с; "
            f"F1 mapped={pr['overall_mapped']['f1'] * 100:.1f}; "
            f"p50={pr['latency']['p50_s'] * 1000:.0f}мс "
            f"p95={pr['latency']['p95_s'] * 1000:.0f}мс; "
            f"NER доля={pr['ner_share']:.2%}"
        )

    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print(f"результат: {OUT}")


main()
