#!/usr/bin/env python3
"""Сэмплер RSS: раз в секунду пишет RSS gunicorn-мастера и каждого воркера
контейнера анализатора (по pid-дереву) в JSONL. Сам завершается через --seconds."""

import argparse
import json
import os
import time
import datetime


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--container", default="litellm-presidio-analyzer-1")
    ap.add_argument("--out", required=True)
    ap.add_argument("--seconds", type=int, default=240)
    args = ap.parse_args()

    end = time.monotonic() + args.seconds
    with open(args.out, "w") as out:
        while time.monotonic() < end:
            try:
                main_pid = int(os.popen(
                    f"docker inspect -f '{{{{.State.Pid}}}}' {args.container}").read().strip())
            except ValueError:
                out.write(json.dumps({"error": "container-not-found"}) + "\n")
                out.flush()
                time.sleep(1)
                continue
            # pid-дерево: master -> gunicorn workers
            ppid = {}
            for p in os.listdir("/proc"):
                if not p.isdigit():
                    continue
                try:
                    with open(f"/proc/{p}/stat", "rb") as f:
                        fields = f.read().split()
                    ppid[int(p)] = int(fields[3])
                except (OSError, IndexError, ValueError):
                    pass
            rec = {"ts": datetime.datetime.now(datetime.UTC).isoformat(),
                   "host_loadavg_1m": float(open("/proc/loadavg").read().split()[0])}
            try:
                rec["master_pid"] = main_pid
                rec["master_rss_kb"] = int([
                    l.split()[1] for l in open(f"/proc/{main_pid}/status")
                    if l.startswith("VmRSS:")][0])
            except OSError:
                pass
            workers = [p for p, pp in ppid.items()
                       if p != main_pid and pp == main_pid and _is_gunicorn(p)]
            rec["workers"] = [{"pid": w, "rss_kb": _rss(w)} for w in sorted(workers)]
            rec["n_workers"] = len(workers)
            out.write(json.dumps(rec) + "\n")
            out.flush()
            time.sleep(1.0)


def _is_gunicorn(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return b"gunicorn" in f.read()
    except OSError:
        return False


def _rss(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/status") as f:
            for l in f:
                if l.startswith("VmRSS:"):
                    return int(l.split()[1])
    except OSError:
        pass
    return -1


if __name__ == "__main__":
    main()
