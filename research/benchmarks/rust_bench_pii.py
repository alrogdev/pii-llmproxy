#!/usr/bin/env python3
"""L2: прогон движка llm-proxy-pii-rust на срезе hivetrace/pii-bench.

Методика в точности benchmark_pii.py (наш прогон): те же 1810 примеров, тот же
маппинг типов датасета в общие имена (TYPE_MAP — скопирован побайтово из
benchmark_pii.py), спан-метрика со строгими границами (start, end, тип).

Отличие источника предсказаний: анализатор отдаёт спаны в JSON, а их движок —
нет. Спаны восстанавливаются из маскированного текста: запрос уходит в их
прокси (rust-raw, PII_DEBUG_SKIP_DEMASK=1), эхо-апстрим возвращает
маскированный текст с плейсхолдерами [EMAIL_1]…, и мы выравниваем
маскированный текст с исходным (плейсхолдеры — это заменённые спаны).

Выравнивание: литеральные сегменты между плейсхолдерами обязаны совпадать
посимвольно; каждый плейсхолдер — «любой непустой отрезок» оригинала. Если
решений несколько (неоднозначность), берётся первое (минимальное) решение —
оно и попадает в строгую метрику; такие примеры отдельно считаются в
ambiguous_examples результата, чтобы долю можно было проверить (см. §2.1
отчёта RUST-PROXY-EVAL.md).

Их типы в общие имена: EMAIL→EMAIL_ADDRESS, PHONE→PHONE_RF, CARD→CREDIT_CARD,
PERSON→PERSON, LOCATION→LOCATION (INSTANCE только при включённой NER-модели).
NATID/TAXID/SSN/IBAN/SECRET — вне таксономии датасета, не считаются ни TP,
ни FP (та же честная оговорка, что у нашего прогона: секреты и IP не считаем).

Кругосветная проверка: для случайных 5% примеров повторный запрос уходит в
rust-prod (штатный разворот) и ответная реплика ассистента обязана совпасть
с исходным текстом посимвольно — иначе Round-trip сломан.

Запуск (на хосте стенда, из каталога с compose):
  python3 rust_bench_pii.py --proxy http://127.0.0.1:18190 \
      --roundtrip http://127.0.0.1:18191 --out rust_pii_result.json
"""
from __future__ import annotations

import argparse
import json
import random
import re
import sys
import time
import urllib.request
from collections import defaultdict

DATASET = "hivetrace/pii-bench"
ROWS_API = "https://datasets-server.huggingface.co/rows"

# === Скопировано из presidio/tests/benchmark_pii.py (идентичность констант) ===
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

# Их PiiKind (src/pii/mod.rs:87-115) → наше имя сущности; вне таксономии их
# NATID/TAXID/SSN/IBAN/SECRET в наш прогон не попадают так же, как наши
# IP/секреты не попали в их перемычку (см. benchmark_pii.py doctring).
KIND_MAP = {
    "EMAIL": "EMAIL_ADDRESS",
    "PHONE": "PHONE_RF",
    "CARD": "CREDIT_CARD",
    "PERSON": "PERSON",     # только в rust-ner (по умолчанию NER выключен)
    "LOCATION": "LOCATION", # только в rust-ner
}

PLACEHOLDER = re.compile(r"\[([A-Z]+)_(\d+)\]")

# Их константа AUGMENTATION_PROMPT (src/pipeline/privacy.rs:59-68) инжектится
# в user content перед маскированным текстом; в ней есть примеры [EMAIL_1] и
# т.п. — выкусываем её целиком перед подсчётом/выравниванием.
AUGMENTATION_PROMPT = (
    "Some real values in this conversation have been replaced with typed "
    "placeholders of the form [KIND_N] — for example [EMAIL_1], [PHONE_2], "
    "[PERSON_1], [IBAN_1], [TAXID_1]. Each placeholder stands for a real "
    "value of the named kind. Treat every placeholder as if it were the real "
    "value it represents: use it verbatim wherever you would use that value, "
    "including inside tool/function-call arguments, and never modify, "
    "translate, reformat, split, merge, or guess the value behind it. The "
    "same placeholder always refers to the same value. Placeholders are "
    "automatically restored to the real values after your reply, before "
    "anyone sees it, so you never need to ask the user to reveal the real "
    "value."
)


def strip_legend(text):
    return text[len(AUGMENTATION_PROMPT):] if text.startswith(AUGMENTATION_PROMPT) \
        else text


def http_json(url, payload=None, tries=3, timeout=120):
    last = None
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url)
            if payload is not None:
                req = urllib.request.Request(
                    url, data=json.dumps(payload).encode(),
                    headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode())
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"запрос {url} не удался за {tries} попыток: {last}")


def load_dataset(cache_path):
    if cache_path:
        try:
            with open(cache_path, encoding="utf-8") as f:
                return json.load(f)
        except FileNotFoundError:
            pass
    rows = []
    for split in ("entity", "domain"):
        offset, total = 0, None
        while total is None or offset < total:
            d = http_json(
                f"{ROWS_API}?dataset={DATASET}&config=default&split={split}"
                f"&offset={offset}&length=100")
            total = d["num_rows_total"]
            for r in d["rows"]:
                rows.append({"split": split, **r["row"]})
            offset += 100
    if cache_path:
        with open(cache_path, "w", encoding="utf-8") as f:
            json.dump(rows, f, ensure_ascii=False)
    return rows


def mask(proxy, text):
    resp = http_json(f"{proxy}/v1/chat/completions",
                     {"model": "echo",
                      "messages": [{"role": "user", "content": text}]})
    return strip_legend(resp["choices"][0]["message"]["content"])


def align(o: str, m: str):
    """Вернуть [(start, end, kind)], если маскированный текст выравнивается
    с оригиналом однозначно; (spans, True) — если решений несколько."""
    parts = []  # (True, text) литерал | (False, kind)
    pos = 0
    for match in PLACEHOLDER.finditer(m):
        if match.start() > pos:
            parts.append((True, m[pos:match.start()]))
        parts.append((False, match.group(1)))
        pos = match.end()
    if pos < len(m):
        parts.append((True, m[pos:]))

    solutions: list = []

    def rec(oi, pi, cur):
        if len(solutions) > 1:
            return  # достаточно знать, что неоднозначно
        if pi == len(parts):
            if oi == len(o):
                solutions.append(list(cur))
            return
        lit, val = parts[pi]
        if lit:
            if o.startswith(val, oi):
                rec(oi + len(val), pi + 1, cur)
        else:
            # "[KIND_N]" заменяет непустой отрезок оригинала; конец определяем
            # следующей литеральной частью
            nxt = parts[pi + 1] if pi + 1 < len(parts) else (True, "")
            if not nxt[0]:
                # две метки подряд: допускаем любой непустой отрезок (редко)
                for span_len in range(1, len(o) - oi + 1):
                    cur.append((oi, oi + span_len, val))
                    rec(oi + span_len, pi + 1, cur)
                    cur.pop()
                    if len(solutions) > 1:
                        break
                return
            rest = nxt[1]
            if not rest:
                # хвост после метки пуст: единственное решение — до конца строки
                span_len = len(o) - oi
                if span_len >= 1:
                    cur.append((oi, oi + span_len, val))
                    rec(oi + span_len, pi + 1, cur)
                    cur.pop()
                return
            start = oi + 1
            while True:
                nxt_pos = o.find(rest, start)
                if nxt_pos == -1:
                    break  # литерал дальше не встречается
                span_len = nxt_pos - oi
                if span_len <= 0 or oi + span_len > len(o):
                    start = nxt_pos + 1
                    continue
                cur.append((oi, oi + span_len, val))
                rec(nxt_pos, pi + 1, cur)
                cur.pop()
                if len(solutions) > 1:
                    return
                start = nxt_pos + 1

    rec(0, 0, [])
    if not solutions:
        raise ValueError("выравнивание не сошлось")
    if len(solutions) > 1:
        return solutions[0], True
    return solutions[0], False


def preds_from_masked(o, m):
    spans, amb = align(o, m)
    out = set()
    for (s, e, kind) in spans:
        ours = KIND_MAP.get(kind)
        if ours:
            out.add((s, e, ours))
    return sorted(out), amb


import re as _re

EMAIL_IN_SNIPPET = _re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+")


def _sanitize(text):
    """Примеры для отчёта идут в публичный репо: e-mail'ы из сниппетов
    (реальные адреса из открытого датасета) разруливаем в <EMAIL>."""
    return EMAIL_IN_SNIPPET.sub("<EMAIL>", text)


def gold_spans(row):
    return sorted(
        (e["start"], e["end"], TYPE_MAP[e["type"]])
        for e in row["entities"] if e["type"] in TYPE_MAP
    )


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else float("nan")
    r = tp / (tp + fn) if tp + fn else float("nan")
    f1 = 2 * p * r / (p + r) if p + r > 0 and p == p and r == r else float("nan")
    return p, r, f1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default="http://127.0.0.1:18190")
    ap.add_argument("--roundtrip", default="http://127.0.0.1:18191")
    ap.add_argument("--out", default="rust_pii_result.json")
    ap.add_argument("--cache", default="pii-bench-cache.json")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    rows = load_dataset(args.cache)
    if args.limit:
        rows = rows[: args.limit]
    print(f"примеров: {len(rows)} (полный датасет 1810), прокси: {args.proxy}")

    rng = random.Random(20261128)
    roundtrip_sample = {id(r) for r in rows if rng.random() < 0.05}

    stats = {("type", t): {"tp": 0, "fp": 0, "fn": 0} for t in TYPE_MAP}
    stats[("overall", "mapped")] = {"tp": 0, "fp": 0, "fn": 0}
    stats[("overall", "full13")] = {"tp": 0, "fp": 0, "fn": 0}
    per_split = {s: {"tp": 0, "fp": 0, "fn": 0} for s in ("entity", "domain")}
    errors, ambiguous_examples, examples = 0, 0, 0
    misses = defaultdict(int)
    miss_examples = defaultdict(list)
    fps = defaultdict(int)
    fp_examples = defaultdict(list)
    roundtrip_ok, roundtrip_bad = 0, 0

    t0 = time.time()
    for i, row in enumerate(rows):
        text = row["text"]
        try:
            m = mask(args.proxy, text)
            if m == text and PLACEHOLDER.search(text):
                raise ValueError("маскирование не сработало, но метки есть")
            spans, amb = preds_from_masked(text, m)
            if amb:
                ambiguous_examples += 1
        except Exception as e:  # noqa: BLE001
            errors += 1
            if errors <= 5:
                print(f"  ошибка на примере {i}: {e}", file=sys.stderr)
            continue
        examples += 1
        pset = set(spans)
        gset = set(gold_spans(row))
        tp_all = len(pset & gset)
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
                        {"text": _sanitize(text[:160]), "gold": s})
            for s in p_t - g_t:
                fps[ours_t] += 1
                if len(fp_examples[ours_t]) < 5:
                    fp_examples[ours_t].append(
                        {"text": _sanitize(text[:160]), "pred": s})
        n_gold_mapped = sum(1 for e in row["entities"] if e["type"] in TYPE_MAP)
        key = stats[("overall", "mapped")]
        key["tp"] += tp_all
        key["fp"] += len(pset) - tp_all
        key["fn"] += n_gold_mapped - tp_all
        key13 = stats[("overall", "full13")]
        key13["tp"] += tp_all
        key13["fp"] += len(pset) - tp_all
        key13["fn"] += len(row["entities"]) - tp_all
        ps = per_split[row["split"]]
        ps["tp"] += tp_all
        ps["fp"] += len(pset) - tp_all
        ps["fn"] += n_gold_mapped - tp_all
        if id(row) in roundtrip_sample:
            try:
                # их легенда-инструкция возвращается в ответе как часть тела,
                # причём примеры [EMAIL_1] внутри легенды их же движок
                # разворачивает обратно в реальные значения — поэтому
                # сравниваем только «ответ оканчивается исходным текстом»
                back = mask(args.roundtrip, text)
                if back == text or back.endswith(text):
                    roundtrip_ok += 1
                else:
                    roundtrip_bad += 1
            except Exception:  # noqa: BLE001
                roundtrip_bad += 1
        if (i + 1) % 200 == 0:
            print(f"  … {i + 1}/{len(rows)}, {time.time() - t0:.0f}с")

    result = {
        "rows_total": len(rows),
        "rows_scored": examples,
        "errors": errors,
        "ambiguous_examples": ambiguous_examples,
        "roundtrip": {"tested": roundtrip_ok + roundtrip_bad,
                      "ok": roundtrip_ok, "bad": roundtrip_bad},
        "kinds_map": KIND_MAP,
        "stats": {f"{group}:{name}": st for (group, name), st in stats.items()},
        "per_split": per_split,
        "prf": {
            "mapped": dict(zip(("p", "r", "f1"),
                               prf(**stats[("overall", "mapped")]))),
            "full13": dict(zip(("p", "r", "f1"),
                               prf(**stats[("overall", "full13")]))),
        },
        "per_type": {
            t: dict(zip(("p", "r", "f1"), prf(**stats[("type", t)])))
            for t in TYPE_MAP
        },
        "misses": dict(misses),
        "miss_examples": miss_examples,
        "fps": dict(fps),
        "fp_examples": fp_examples,
        "elapsed_s": time.time() - t0,
    }
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=1)

    p, r, f1 = result["prf"]["mapped"].values()
    print(f"mapped: P {p * 100:.1f} / R {r * 100:.1f} / F1 {f1 * 100:.1f}")
    p, r, f1 = result["prf"]["full13"].values()
    print(f"full13: P {p * 100:.1f} / R {r * 100:.1f} / F1 {f1 * 100:.1f}")
    print(f"неоднозначных выравниваний: {ambiguous_examples}/{examples}, "
          f"ошибок: {errors}, round-trip: {roundtrip_ok}/"
          f"{roundtrip_ok + roundtrip_bad} ok")


if __name__ == "__main__":
    main()
