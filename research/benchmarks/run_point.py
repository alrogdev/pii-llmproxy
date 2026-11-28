#!/usr/bin/env python3
"""Запуск одной точки нагрузки в валидированном окне тишины.

Стартовать только если в caddy-логе нет чужих HTTP ≥90 с; после 60-секунды
замера проверить лог за окно: если влетел чужой запрос — повтор (макс 4).

Вызов (на хосте стенда): python3 run_point.py --concurrency 8 --tag W2
"""

import argparse
import json
import subprocess
import time

LOG = "/var/lib/docker/volumes/litellm_caddy_data/_data/access.log"


def caddy_ts() -> float:
    """ts последней чужой HTTP-записи в access.log."""
    out = subprocess.run(["tail", "-c", "400000", LOG], capture_output=True).stdout
    last = 0.0
    for line in out.decode().splitlines():
        try:
            ts = float(json.loads(line)["ts"])
            if ts > last:
                last = ts
        except Exception:
            pass
    return last


def run_probe(cons: int, tag: str, out: str) -> tuple[int, str]:
    proc = subprocess.run(
        ["docker", "exec", "pii-loadprobe", "python", "/app/load_probe.py",
         "--url", "http://presidio-analyzer:3000/analyze",
         "--length-bytes", "2048", "--duration", "60", "--concurrency", str(cons),
         "--warmup", "3", "--json-out", out,
         "--note", f"{tag} validated-quiet-window"],
        capture_output=True, text=True, timeout=300)
    return proc.returncode, proc.stdout.strip() + proc.stderr.strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--concurrency", type=int, required=True)
    ap.add_argument("--tag", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--quiet-seconds", type=int, default=90)
    ap.add_argument("--attempts", type=int, default=4)
    ap.add_argument("--length", type=int, default=2048)
    ap.add_argument("--duration", type=float, default=60.0)
    args = ap.parse_args()

    for attempt in range(1, args.attempts + 1):
        # 1) тишина до старта
        while True:
            idle = time.time() - caddy_ts()
            if idle >= args.quiet_seconds:
                break
            print(f"  waiting for quiet window ({idle:.0f}s, want {args.quiet_seconds}s)",
                  flush=True)
            time.sleep(20)
        t_open = time.time()
        code, out = run_probe(args.concurrency, args.tag, args.out)
        # 2) чужой трафик внутри окна?
        intruders = sum(1 for t in [caddy_ts()]
                        if t > t_open)  # точность достаточна: last ts после старта
        try:
            d = json.loads(out.splitlines()[-1] if out else "{}")
        except Exception:
            d = {"n_err": -1}
        if intruders == 0 and d.get("n_err") == 0 and code == 0:
            print(f"CLEAN {args.tag} C={args.concurrency} attempt={attempt}: {out}", flush=True)
            return 0
        print(f"RETRY {args.tag} C={args.concurrency} attempt={attempt} "
              f"intruders={intruders} n_err={d.get('n_err')}: {out[:400]}", flush=True)
    print("FAILED all attempts", flush=True)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
