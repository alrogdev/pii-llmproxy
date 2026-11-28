#!/usr/bin/env python3
"""L2: прогон нашей матрицы распознавания (presidio/tests/test_matrix.py) через
движок llm-proxy-pii-rust.

Как compare_engines.py (guardrails-llm-filter), только у их движка типы
плейсхолдеров [EMAIL_1]… и маску наблюдаем через rust-raw
(PII_DEBUG_SKIP_DEMASK=1). Критерий кейса прежний: в expect — { our: min_count },
пропуск = сети предсказанных меньше минимума, лишнее — метка, которой нет
в expect (только маппируемые типы, см. KIND_MAP).

Запуск (на хосте стенда, в каталоге с compose и test_matrix.py):
  python3 rust_compare_matrix.py --proxy http://127.0.0.1:18190 \
      --out rust_matrix_result.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
import urllib.error

sys.path.insert(0, ".")
from test_matrix import CASES  # noqa: E402

# их PiiKind → наши имена сущностей (ср. KIND_MAP в rust_bench_pii.py)
KIND_MAP = {
    "EMAIL": "EMAIL_ADDRESS",
    "PHONE": "PHONE_RF",
    "CARD": "CREDIT_CARD",
    "PERSON": "PERSON",
    "LOCATION": "LOCATION",
}
# SECRET у них один вид на секреты; у нас в матрице два (API_KEY/SECRET_TOKEN) —
# считаем bucket'ом: передаём и как API_KEY, и как SECRET_TOKEN.
SECRET_BUCKET = {"API_KEY", "SECRET_TOKEN"}

PLACEHOLDER = re.compile(r"\[([A-Z]+)_(\d+)\]")

# Легенда их движка (AUGMENTATION_PROMPT, src/pipeline/privacy.rs:59-68) идёт
# в user content перед текстом и содержит примеры [EMAIL_1]… — выкусываем.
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


def send(proxy: str, text: str) -> str:
    body = json.dumps({
        "model": "echo",
        "messages": [{"role": "user", "content": text}],
    }).encode()
    req = urllib.request.Request(
        f"{proxy}/v1/chat/completions", data=body,
        headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            resp = json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return f"__ERROR__ {e.code} {e.read().decode()[:300]}"
    return strip_legend(resp["choices"][0]["message"]["content"])


def predict(text: str, proxy: str):
    masked = send(proxy, text)
    counts: dict[str, int] = {}
    err = None
    if masked.startswith("__ERROR__"):
        err = masked
        return counts, None, err
    for kind, _num in PLACEHOLDER.findall(masked):
        ours = KIND_MAP.get(kind)
        if ours:
            counts[ours] = counts.get(ours, 0) + 1
        if kind == "SECRET":
            for t in SECRET_BUCKET:
                counts[t] = counts.get(t, 0) + 1
    return counts, masked, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default="http://127.0.0.1:18190")
    ap.add_argument("--out", default="rust_matrix_result.json")
    args = ap.parse_args()

    rows = []
    ok_total = 0
    for group, name, text, expect in CASES:
        got, masked, err = predict(text, args.proxy)
        if err is not None:
            rows.append({"group": group, "name": name, "ok": False,
                         "error": err[:300], "expected": expect})
            continue
        missing = {t: n for t, n in expect.items() if got.get(t, 0) < n}
        unexpected = {t: c for t, c in got.items() if t not in expect}
        ok = not missing and not unexpected
        ok_total += ok
        rows.append({
            "group": group, "name": name, "ok": ok, "expected": expect,
            "counts": got, "missing": missing, "unexpected": unexpected,
        })

    result = {
        "total": len(CASES), "ok": ok_total,
        "by_group": {},
        "rows": rows,
    }
    for r in rows:
        g = result["by_group"].setdefault(r["group"], {"total": 0, "ok": 0})
        g["total"] += 1
        g["ok"] += r["ok"]
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=1)

    print(f"итог: {ok_total}/{len(CASES)}")
    for group, st in result["by_group"].items():
        print(f"  {group}: {st['ok']}/{st['total']}")
    bad = [r for r in rows if not r["ok"]]
    if bad:
        print("несошедшиеся (первые 20):")
        for r in bad[:20]:
            print(f"  [{r['group']}] {r['name']}: expect={r.get('expected')} "
                  f"got={r.get('counts', r.get('error'))} missing={r.get('missing')} "
                  f"extra={r.get('unexpected')}")


if __name__ == "__main__":
    main()
