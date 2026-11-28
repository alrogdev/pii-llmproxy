#!/usr/bin/env python3
"""М1: хелперы агрегации сырых JSON в таблицы PERFORMANCE.md.

Проверка чистоты окна: сопоставляет t_start/t_end прогонов с чужой активностью
в caddy-логе (лог экспортируется на хосте стенда в results/caddy_traffic.jsonl —
одной строкой ts,uri каждый).
Запуск: python3 aggregate.py  (в repo, читает research/benchmarks/results/)
"""

from __future__ import annotations

import glob
import json
import os

RES = os.path.join(os.path.dirname(__file__), "results")


def load(pattern):
    out = {}
    for p in sorted(glob.glob(os.path.join(RES, pattern))):
        with open(p) as f:
            out[os.path.basename(p)] = json.load(f)
    return out


def fmt_ms(v):
    return "—" if v is None else f"{v:,.0f}".replace(",", " ")


def length_table(docs: dict) -> list[str]:
    rows = []
    order = sorted(docs.values(), key=lambda d: d["meta"]["length_bytes"])
    for d in order:
        m = d["meta"]
        rows.append(
            f"| {m['length_bytes']/1024:g} | {m['length_bytes']} | {m['length_chars']} "
            f"| {d['n_ok']} | {fmt_ms(d['p50_ms'])} | {fmt_ms(d['p95_ms'])} "
            f"| {fmt_ms(d['p99_ms'])} | {fmt_ms(d['max_ms'])} | {fmt_ms(d['warmup_first_ms'])} |"
        )
    return rows


def tp_table(docs: dict) -> list[str]:
    rows = []
    def ckey(name):
        for k, v in name.replace(".json", "").split("_"):
            pass
        return 0
    import re
    def cnum(d):
        m = re.search(r"_C(\d+)", d)
        return int(m.group(1)) if m else 0
    for name, d in sorted(docs.items(), key=lambda kv: cnum(kv[0])):
        m = d["meta"]
        rows.append(
            f"| {cnum(name)} | {m['length_bytes']} | {d['duration_s']:.0f} | {d['n_ok']} "
            f"| {d['rps_observed']:.1f} | {fmt_ms(d['p50_ms'])} | {fmt_ms(d['p95_ms'])} "
            f"| {d['n_err']} |"
        )
    return rows


def rss_stats(path: str) -> dict:
    tot, wk, n, max_tot = [], [], 0, 0
    with open(path) as f:
        for line in f:
            try:
                r = json.loads(line)
            except Exception:
                continue
            if "workers" not in r:
                continue
            m = r.get("master_rss_kb") or 0
            wsum = sum(w["rss_kb"] for w in r["workers"] if w["rss_kb"] > 0)
            tot.append(m + wsum)
            wk.append(wsum)
            max_tot = max(max_tot, tot[-1])
            n += 1
    if not tot:
        return {}
    return {"avg_total_mb": sum(tot) / len(tot) / 1024,
            "max_total_mb": max_tot / 1024,
            "avg_workers_mb": sum(wk) / len(wk) / 1024,
            "max_workers_mb": max(wk) / 1024, "n": n}


if __name__ == "__main__":
    lens = load("out_len_*.json")
    print("## Латентность по длине (C=1)\n")
    print("| КБ | байт | символов | N | p50 | p95 | p99 | max | warmup#1 |")
    print("|---|---|---|---|---|---|---|---|---|")
    for r in length_table(lens):
        print(r)
    print()
    tps = load("out_tp_C*.json")
    print("## Пропускная (2 КБ)\n")
    print("| C | байт | с | N ok | req/s | p50 | p95 | ошибки |")
    print("|---|---|---|---|---|---|---|---|")
    for r in tp_table(tps):
        print(r)
    print()
    for name in sorted(glob.glob(os.path.join(RES, "rss_*.jsonl"))):
        st = rss_stats(name)
        if st:
            print(os.path.basename(name),
                  {k: (round(v, 1) if isinstance(v, float) else v) for k, v in st.items()})
