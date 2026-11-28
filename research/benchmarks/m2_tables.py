#!/usr/bin/env python3
"""M2: таблицы PERFORMANCE.md §5 из сырых JSON прогонов WORKERS=2 + mem_limit 6g.

Читает research/benchmarks/results/:
  out_w2_6g_C*.json   — точки C=1..32, 60 с, 2 КБ
  out_tp_C*.json      — точки W1 из M1 (для сравнения при равном C)
  rssW2_6g_all.jsonl  — RSS-сэмплер за всё окно W2×6g
  warmcheck_w2_6g.json — прогревочный прогон после подъёма контейнера

Запуск: python3 m2_tables.py   (в repo)
"""

from __future__ import annotations

import glob
import json
import os
import re

RES = os.path.join(os.path.dirname(__file__), "results")
SERVICE_MS = 69.0  # p50 при C=1/W2 = сервисное время одного запроса 2 КБ


def load(pattern: str) -> dict:
    out = {}
    for p in sorted(glob.glob(os.path.join(RES, pattern))):
        with open(p) as f:
            out[os.path.basename(p)] = json.load(f)
    return out


def cnum(name: str) -> int:
    m = re.search(r"_C(\d+)\.json$", name)
    return int(m.group(1)) if m else 0


def main() -> None:
    w2 = {n: d for n, d in load("out_w2_6g_C*.json").items()}
    w1 = {n: d for n, d in load("out_tp_C*.json").items()}
    w1_by_c = {cnum(n): d for n, d in w1.items() if not n.startswith("out_tpW2")}

    print("### W2 x 6g: пропускная и задержка (2 КБ, 60 с на точку)\n")
    print("| C | N ok | req/s | p50, мс | p95, мс | p99, мс | ошибки | ожидание в очереди*, мс |")
    print("|---|---|---|---|---|---|---|---|")
    for name, d in sorted(w2.items(), key=lambda kv: cnum(kv[0])):
        c = cnum(name)
        print(f"| {c} | {d['n_ok']} | {d['rps_observed']:.2f} | {d['p50_ms']:.0f} "
              f"| {d['p95_ms']:.0f} | {d['p99_ms']:.0f} | {d['n_err']} "
              f"| {max(0, round(d['p50_ms'] - SERVICE_MS))} |")
    print()

    print("### W1 (M1) против W2 x 6g при равном C (2 КБ)\n")
    print("| C | W1 req/s | W1 p95, мс | W2 req/s | W2 p95, мс | выигрыш p95 | ускорение req/s |")
    print("|---|---|---|---|---|---|---|")
    for name, d2 in sorted(w2.items(), key=lambda kv: cnum(kv[0])):
        c = cnum(name)
        d1 = w1_by_c.get(c)
        if not d1:
            continue
        dp95 = (d2["p95_ms"] - d1["p95_ms"]) / d1["p95_ms"] * 100
        dreq = d2["rps_observed"] / d1["rps_observed"]
        print(f"| {c} | {d1['rps_observed']:.1f} | {d1['p95_ms']:.0f} "
              f"| {d2['rps_observed']:.2f} | {d2['p95_ms']:.0f} "
              f"| {dp95:+.0f}% | x{dreq:.2f} |")
    print()

    rss = os.path.join(RES, "rssW2_6g_all.jsonl")
    rows = []
    with open(rss) as f:
        for line in f:
            r = json.loads(line)
            if "workers" in r:
                rows.append(r)
    if rows:
        per_worker = [w["rss_kb"] for r in rows for w in r["workers"]]
        sums = [sum(w["rss_kb"] for w in r["workers"]) for r in rows]
        masters = [r.get("master_rss_kb", 0) for r in rows]
        print("### RSS при W2 x 6g (сэмплер раз в секунду, всё окно)\n")
        print(f"* сэмплов: {len(rows)}, окно: {rows[0]['ts']} — {rows[-1]['ts']}, "
              f"n_workers: {sorted({r['n_workers'] for r in rows})}")
        print(f"* воркер: avg {sum(per_worker)/len(per_worker)/1024:.0f} МиБ, "
              f"min {min(per_worker)/1024:.0f}, max {max(per_worker)/1024:.0f}")
        print(f"* сумма воркеров: avg {sum(sums)/len(sums)/1024:.0f} МиБ, "
              f"max {max(sums)/1024:.0f}")
        print(f"* мастер: max {max(masters)/1024:.0f} МиБ")
        print()

    wc = os.path.join(RES, "warmcheck_w2_6g.json")
    if os.path.exists(wc):
        d = json.load(open(wc))
        print(f"Прогрев после подъёма: {d['n_ok']} запросов, p50 {d['p50_ms']:.0f} мс, "
              f"ошибок {d['n_err']} ({d['t_start_utc']})")


if __name__ == "__main__":
    main()
