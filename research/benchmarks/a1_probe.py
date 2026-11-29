#!/usr/bin/env python3
"""A1-гейт (S5 §4, шаг 1): Powpowpow23/ru-pii-ner-a1 на полном pii-bench.

Модель: Powpowpow23/ru-pii-ner-a1 @ 67a6270bf24661bf62ea0e93582d02edcc8ee517
(Apache-2.0, int8 ~99 МБ, окно 256 токенов, страйд 64, CPUExecutionProvider).
нонс sha256(onnx/model.int8.onnx) = 0884223e… проверен против опубликованного
SHA256SUMS; asset_manifest.json проверяется runtime'ом при загрузке (verify=True).

Вывод — официальным runtime-классом из репозитория модели (src/ru_pii_ner/
runtime.py @ той же ревизии, vendored рядом как a1_pii_ner_runtime.py):
жёсткие метки, независимые BIO-головы на тип (25 колонок [tokens, 25, 3]),
калиброванного score нет — порогование невозможно и не выполняется.

Правила увязки таксономии A1 → pii-bench (зафиксированы ДО прогона, применяются
одинаково ко всем примерам; сверены с rules из S3 onnx_probe.py):

  FULL_NAME            → PERSON (bench NAME)
  CARDHOLDER_NAME      → PERSON (другого типа имени у модели нет)
  ADDRESS              → LOCATION (bench ADDRESS)
  COUNTRY, REGION, DISTRICT, CITY, STREET, HOUSE, APARTMENT, POSTCODE
                       → LOCATION, части адреса; смежные части с зазором из
                         {пробел, \\n, \\r, \\t, ',', '.', '-'} склеиваются в
                         один спан (как rubert-адрес в S3); часть, вложенная в
                         спан родительского ADDRESS, выбрасывается — модель
                         отдаёт и родителя, и части, на строгой метрике дубль
                         был бы двойным FP;
  PASSPORT             → PASSPORT_RF
  INN                  → INN_RU
  EMAIL                → EMAIL_ADDRESS
  PHONE                → PHONE_RF
  CARD_NUMBER          → CREDIT_CARD
  остальные 9 типов (DATE_OF_BIRTH, BIRTH_PLACE, CITIZENSHIP, PASSPORT_ISSUER,
  DEPARTMENT_CODE, PASSPORT_ISSUE_DATE, DRIVER_LICENSE, CVV, PIN) — вне
  датасетовой таксономии bench: не считаются ни TP, ни FP (как в S3);
  края спанов подрезаются по whitespace (правило S3, opf-рантайм).

ОГРН/ОГРНИП/КПП/СНИЛС у A1 типов НЕТ (проверено по inference_config.json,
25 типов) — инвентаризировано, не выдумано; маппинг для них невозможен.

Метрика: строгая спан-метрика benchmark_pii.py/onnx_probe.py — TP = точное
совпадение (start, end, тип); предсказание без точного совпадения — один FP;
377 золотых спанов типов, которых у модели нет (СНИЛС/ОГРН/ОГРНИП/КПП), дадут
FN, что честно отражает её невозможность закрыть реквизиты.

Режимы запуска (в sidecar-контейнере на стенде, НЕ в продовом образе):
  A1_MODEL=/probe/models/a1 REVISION=67a6270… python a1_probe.py bench
  python a1_probe.py latency            # 0.5/2/8 КБ, p50/p95/p99, LAT_RUNS=21
  python a1_probe.py serve              # HTTP-сервис для нагрузчика, порт 8080

Переменные: PROBE_DIR (по умолчанию /probe), A1_THREADS (потоки ORT-сессии,
по умолчанию 1 — дефолт официального runtime).

Печатает один JSON (прогресс — в stderr).
"""

from __future__ import annotations

import argparse
import json
import os
import resource
import statistics
import sys
import threading
import time
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from a1_pii_ner_runtime import PiiNER  # официальный runtime модели @ 67a6270b

REVISION = os.environ.get("REVISION", "67a6270bf24661bf62ea0e93582d02edcc8ee517")
PROBE_DIR = os.environ.get("PROBE_DIR", "/probe")
A1_THREADS = int(os.environ.get("A1_THREADS", "1"))
MODEL_DIR = os.path.join(PROBE_DIR, "models", "a1")
BENCH_CACHE = os.path.join(PROBE_DIR, "data", "pii-bench.json")
LAT_RUNS = int(os.environ.get("LAT_RUNS", "21"))

# Тот же маппинг bench-типов, что в onnx_probe.py / benchmark_pii.py.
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

# Правила увязки (см. docstring) — фиксируются до прогона.
PERSON_TYPES = {"FULL_NAME", "CARDHOLDER_NAME"}
ADDRESS_PART_TYPES = {"COUNTRY", "REGION", "DISTRICT", "CITY", "STREET",
                      "HOUSE", "APARTMENT", "POSTCODE"}
SIMPLE_MAP = {
    "PASSPORT": "PASSPORT_RF",
    "INN": "INN_RU",
    "EMAIL": "EMAIL_ADDRESS",
    "PHONE": "PHONE_RF",
    "CARD_NUMBER": "CREDIT_CARD",
}
CONNECTOR_CHARS = set(" \n\r\t,.-")


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def load_dataset(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def gold_spans(row: dict) -> set[tuple[int, int, str]]:
    return {
        (e["start"], e["end"], TYPE_MAP[e["type"]])
        for e in row["entities"] if e["type"] in TYPE_MAP
    }


def trim_span(text: str, s: int, e: int) -> tuple[int, int] | None:
    while s < e and text[s].isspace():
        s += 1
    while e > s and text[e - 1].isspace():
        e -= 1
    return (s, e) if e > s else None


def to_bench(text: str, entities: list[dict]) -> list[tuple[int, int, str]]:
    """A1-сущности → спаны в терминах bench (правила в docstring)."""
    simple = []
    loc_address = []
    loc_parts = []
    for ent in entities:
        span = trim_span(text, ent["start"], ent["end"])
        if span is None:
            continue
        s, e = span
        t = ent["type"]
        if t in PERSON_TYPES:
            simple.append((s, e, "PERSON"))
        elif t == "ADDRESS":
            loc_address.append((s, e, "LOCATION"))
        elif t in ADDRESS_PART_TYPES:
            loc_parts.append((s, e))
        elif t in SIMPLE_MAP:
            simple.append((s, e, SIMPLE_MAP[t]))
        # остальные типы — вне таксономии bench: не считаем

    # смежные части адреса склеиваются (как rubert-адрес в S3)
    merged_parts = []
    for s, e in sorted(loc_parts):
        if merged_parts and s > merged_parts[-1][1] and \
                not (set(text[merged_parts[-1][1]:s]) - CONNECTOR_CHARS):
            merged_parts[-1] = (merged_parts[-1][0], e)
        elif merged_parts and s <= merged_parts[-1][1]:  # перекрытие
            merged_parts[-1] = (merged_parts[-1][0], max(merged_parts[-1][1], e))
        else:
            merged_parts.append((s, e))

    # часть, вложенная в родительский ADDRESS-спан, — выбросить (дубль)
    used = list(loc_address)
    for ps, pe in merged_parts:
        if any(aspan[0] <= ps and pe <= aspan[1] for aspan in loc_address):
            continue
        used.append((ps, pe, "LOCATION"))
    return sorted(set(used + simple))


def metric(rows: list[dict], predict) -> dict:
    """Строгая спан-метрика (семантика TP/FP/FN — как в onnx_probe.metric)."""
    stats = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    t0 = time.perf_counter()
    for i, row in enumerate(rows, 1):
        if i % 200 == 0 or i == len(rows):
            log(f"  … {i}/{len(rows)}, {time.perf_counter() - t0:.0f}с")
        gold = gold_spans(row)
        preds = to_bench(row["text"], predict(row["text"]))
        matched = set()
        for ps, pe, types in [(s, e, (t,)) for s, e, t in preds]:
            hit = next((t for s, e, t in gold if s == ps and e == pe and t in types),
                       None)
            if hit is not None:
                stats[hit]["tp"] += 1
                matched.add((ps, pe, hit))
            else:
                stats[types[0]]["fp"] += 1
        for s, e, t in gold:
            if (s, e, t) not in matched:
                stats[t]["fn"] += 1
    all_counts = {k: sum(st[k] for st in stats.values()) for k in ("tp", "fp", "fn")}
    stats["_all"] = all_counts
    return stats


def prf(s):
    tp, fp, fn = s["tp"], s["fp"], s["fn"]
    p = tp / (tp + fp) if tp + fp else float("nan")
    r = tp / (tp + fn) if tp + fn else float("nan")
    f1 = 2 * p * r / (p + r) if p + r > 0 else float("nan")
    return p, r, f1


def pct(sorted_ts: list[float], q: float) -> float:
    return sorted_ts[max(0, int(-(-len(sorted_ts) * q // 1)) - 1)]  # nearest-rank


def text_of_len(target: int) -> str:
    base = ("Клиент: Иванов Пётр Сергеевич, паспорт 4505 678901, ИНН 7707083893, "
            "СНИЛС 112-233-445 95, телефон +7 (495) 500-55-50, "
            "почта ivanov@example.com, карта 4111 1111 1111 1111, "
            "адрес: г. Москва, ул. Тверская, д. 1, кв. 12. "
            "Дополнительный текст для объёма запроса. ")
    out = base * (target // len(base) + 1)
    return out[:target]


def load_model() -> tuple[PiiNER, dict]:
    log(f"[a1] загрузка модели (threads={A1_THREADS})…")
    t0 = time.perf_counter()
    model = PiiNER(MODEL_DIR, precision="int8", threads=A1_THREADS, verify=True)
    load_s = round(time.perf_counter() - t0, 2)
    t0 = time.perf_counter()
    model.predict("Иванов Иван Иванович, тел. +7 999 111-22-33")
    first_s = round(time.perf_counter() - t0, 3)
    weights_mb = round(os.path.getsize(os.path.join(
        MODEL_DIR, "onnx", "model.int8.onnx")) / 1024 / 1024, 1)
    info = {"revision": REVISION, "threads": A1_THREADS, "load_s": load_s,
            "first_pred_s": first_s, "weights_mb_int8": weights_mb,
            "ram_peak_mib": round(resource.getrusage(
                resource.RUSAGE_SELF).ru_maxrss / 1024, 1)}
    log(f"[a1] {info}")
    return model, info


def predict_fn(model: PiiNER):
    # metric() сам прогоняет вывод через to_bench() — вернуть «сырые» сущности
    return lambda text: model.predict(text)


def run_bench(model: PiiNER) -> dict:
    rows = load_dataset(BENCH_CACHE)
    log(f"[a1] бенчмарк: {len(rows)} примеров…")
    t0 = time.perf_counter()
    stats = metric(rows, predict_fn(model))
    out = {
        "examples": len(rows),
        "elapsed_s": round(time.perf_counter() - t0, 1),
        "per_type": {}, "overall": {},
    }
    for bench_t in TYPE_MAP:
        p, r, f1 = prf(stats[TYPE_MAP[bench_t]])
        s = stats[TYPE_MAP[bench_t]]
        out["per_type"][bench_t] = {
            "P": round(p * 100, 1) if p == p else None,
            "R": round(r * 100, 1) if r == r else None,
            "F1": round(f1 * 100, 1) if f1 == f1 else None,
            "TP": s["tp"], "FP": s["fp"], "FN": s["fn"],
        }
    p, r, f1 = prf(stats["_all"])
    s = stats["_all"]
    out["overall"] = {
        "P": round(p * 100, 1) if p == p else None,
        "R": round(r * 100, 1) if r == r else None,
        "F1": round(f1 * 100, 1) if f1 == f1 else None,
        "TP": s["tp"], "FP": s["fp"], "FN": s["fn"],
    }
    return out


def run_latency(model: PiiNER) -> dict:
    out = {}
    for label, size in (("0.5kb", 500), ("2kb", 2000), ("8kb", 8000)):
        text = text_of_len(size)
        fn = predict_fn(model)
        fn(text)  # прогрев (первое включает чанкование)
        fn(text)
        timings = []
        for _ in range(LAT_RUNS):
            t = time.perf_counter()
            fn(text)
            timings.append(time.perf_counter() - t)
        timings.sort()
        out[label] = {
            "chars": len(text), "runs": LAT_RUNS,
            "p50_ms": round(pct(timings, 0.5) * 1000, 1),
            "p95_ms": round(pct(timings, 0.95) * 1000, 1),
            "p99_ms": round(pct(timings, 0.99) * 1000, 1),
            "min_ms": round(timings[0] * 1000, 1),
            "max_ms": round(timings[-1] * 1000, 1),
        }
        log(f"[a1] latency {label}: {out[label]}")
    return out


class Handler(BaseHTTPRequestHandler):
    model = None

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        req = json.loads(self.rfile.read(n) or b"{}")
        t = time.perf_counter()
        try:
            ents = to_bench(req.get("text", ""), self.model.predict(req.get("text", "")))
            body = json.dumps({"entities": [
                {"start": s, "end": e, "type": t} for s, e, t in ents]}).encode()
        except Exception as exc:  # noqa: BLE001 — отдать ошибку клиенту
            self.send_response(500)
            self.end_headers()
            self.wfile.write(str(exc).encode())
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        log(f"… {req.get('ms', '')} {round((time.perf_counter() - t) * 1000)}мс")

    def log_message(self, format, *args):  # noqa: A002 — тише
        pass


def run_serve(model: PiiNER, port: int = 8080) -> None:
    Handler.model = model
    log(f"[a1] serve :{port}")
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["bench", "latency", "serve"])
    args = ap.parse_args()
    model, info = load_model()
    result = {"candidate": "a1", "model": "Powpowpow23/ru-pii-ner-a1", **info}
    if args.mode == "bench":
        result["bench"] = run_bench(model)
    elif args.mode == "latency":
        result["latency"] = run_latency(model)
    else:
        run_serve(model)
        return
    result["ram_peak_mib"] = round(resource.getrusage(
        resource.RUSAGE_SELF).ru_maxrss / 1024, 1)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
