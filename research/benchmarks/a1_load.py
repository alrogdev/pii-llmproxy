#!/usr/bin/env python3
"""Нагрузчик A1-гейта: точка p95 при C = 1..8 на тексте 2 КБ.

Запускается НА ХОСТЕ стенда (вне контейнера модели — CPU-конкуренции нет,
как в M1/load_probe.py), бьёт в a1_probe.py serve внутри sidecar-контейнера:
  python3 a1_load.py --port 8119 --url http://127.0.0.1:8119/predict
 siege (не) — только stdlib.

На каждый C: WARMUP=3 прогрева, затем N=50 запросов с N потоками
(C=1..8); на выходе — JSON с p50/p95/p99 и rps по каждому C.
Текст — тот же 2000-символьный, что в a1_probe.py text_of_len(2000).
"""

from __future__ import annotations

import json
import threading
import time
import urllib.request
from collections.abc import Iterator

TEXT_ALIGNED = (
    "Клиент: Иванов Пётр Сергеевич, паспорт 4505 678901, ИНН 7707083893, "
    "СНИЛС 112-233-445 95, телефон +7 (495) 500-55-50, "
    "почта ivanov@example.com, карта 4111 1111 1111 1111, "
    "адрес: г. Москва, ул. Тверская, д. 1, кв. 12. "
    "Дополнительный текст для объёма запроса. "
) * 8
TEXT = TEXT_ALIGNED[:2000]


def pump(url: str, iters, timings: list,
         n_iters: int, stop: threading.Event) -> None:
    data = json.dumps({"text": TEXT}).encode()
    req = urllib.request.Request(url, data=data,
                                 headers={"Content-Type": "application/json"})
    done = 0
    blur = None
    while True:
        if iters is not None:
            try:
                next(iters)
            except StopIteration:
                return
        elif done >= n_iters:
            return
        if stop.is_set():
            return
        t = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                r.read()
        except Exception as exc:  # noqa: BLE001
            blur = str(exc)
            return
        timings.append(time.perf_counter() - t)
        done += 1
    if blur is not None:
        timings.append(f"ERROR: {blur}")


def nearest_rank(sorted_ts: list[float], q: float) -> float:
    import math
    return sorted_ts[max(0, math.ceil(len(sorted_ts) * q) - 1)]


def run_point(url: str, c: int, n: int = 50) -> dict:
    # прогрев
    warm = []
    error = []
    pump(url, None, warm, 3, threading.Event())
    if warm and isinstance(warm[-1], str):
        error.append(warm[-1])
        warm = []
    timings: list = []
    iters = iter(range(n))
    stop = threading.Event()
    threads = [threading.Thread(target=pump, args=(url, iters, timings, n, stop))
               for _ in range(c)]
    t0 = time.perf_counter()
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    wall = time.perf_counter() - t0
    ts = sorted(t for t in timings if not isinstance(t, str))
    err = [t for t in timings if isinstance(t, str)] or error
    return {
        "c": c, "n": len(timings), "wall_s": round(wall, 2),
        "rps": round(len(timings) / wall, 2),
        "p50_ms": round(nearest_rank(ts, 0.5) * 1000, 1) if ts else None,
        "p95_ms": round(nearest_rank(ts, 0.95) * 1000, 1) if ts else None,
        "p99_ms": round(nearest_rank(ts, 0.99) * 1000, 1) if ts else None,
        "min_ms": round(ts[0] * 1000, 1) if ts else None,
        "max_ms": round(ts[-1] * 1000, 1) if ts else None,
        "error": err[0] if err else None,
    }


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8119/predict")
    ap.add_argument("--n", type=int, default=50)
    ap.add_argument("--cs", default="1,2,3,4,5,6,7,8")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    result = {"text_chars": len(TEXT), "n_per_c": args.n, "points": []}
    for c in [int(x) for x in args.cs.split(",")]:
        pt = run_point(args.url, c, args.n)
        result["points"].append(pt)
        print(json.dumps(pt, ensure_ascii=False), flush=True)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
