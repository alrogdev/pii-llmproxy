#!/usr/bin/env python3
"""L1: та же матрица граничных кейсов в профилях fast и balanced.

Зачем: карточка t_b46e3625 требует «матрица 94 кейса должна проходить в
max; для fast/balanced — либо проходить, либо расхождения поимённо».
Скрипт переиспользует CASES/analyze/пороги из test_matrix.py (тот же
файл!), но добавляет `profile` в запрос /analyze и печатает, какие
кейсы требуют NER.

Запуск:
  docker cp presidio/tests/{test_matrix,test_matrix_profiles}.py litellm-litellm-1:/tmp/
  docker exec litellm-litellm-1 python /tmp/test_matrix_profiles.py
"""

import json
import sys
import urllib.error
import urllib.request

sys.path.insert(0, "/tmp")
from test_matrix import CASES, apply_thresholds, counts  # noqa: E402

ANALYZER = "http://presidio-analyzer:3000"

PROFILES = ("fast", "balanced")


def analyze(text: str, profile: str):
    payload = {
        "text": text, "language": "ru", "entities": _entities(), "profile": profile,
    }
    req = urllib.request.Request(
        f"{ANALYZER}/analyze",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            ner = r.headers.get("X-Ner-Invoked") == "1"
            return json.loads(r.read().decode()), ner
    except urllib.error.HTTPError as e:
        return {"error": e.code, "body": e.read().decode()[:300]}, False


_ENTITIES_CACHE = None


def _entities():
    global _ENTITIES_CACHE
    if _ENTITIES_CACHE is None:
        import test_matrix
        _ENTITIES_CACHE = test_matrix.ENTITIES
    return _ENTITIES_CACHE


def main() -> int:
    summary = {}
    for profile in PROFILES:
        rows = []
        passed = failed = 0
        ner_cases = []
        for group, name, text, expect in CASES:
            raw, ner_used = analyze(text, profile)
            if isinstance(raw, dict) and "error" in raw:
                status, detail = "ERROR", raw
            else:
                kept = apply_thresholds(raw)
                got = counts(kept)
                missing = {e: c for e, c in expect.items() if got.get(e, 0) < c}
                unexpected = {e: c for e, c in got.items() if e not in expect}
                ok = not missing and not unexpected
                status = "PASS" if ok else "FAIL"
                detail = {"expected": expect, "got": got}
                if not ok:
                    failed += 1
                passed += ok
            if ner_used:
                ner_cases.append(name)
            rows.append({
                "group": group, "case": name, "status": status,
                "detail": detail,
            })
        diverging = [r["case"] for r in rows if r["status"] != "PASS"]
        summary[profile] = {
            "passed": passed, "failed": failed, "total": len(rows),
            "ner_cases": ner_cases, "ner_share": len(ner_cases) / len(rows),
            "diverging": diverging,
        }
        print(f"== профиль {profile}: passed={passed}/{len(rows)} "
              f"NER в {len(ner_cases)} кейсах ==")
        for name in diverging:
            row = next(r for r in rows if r["case"] == name)
            print(f"  [{row['status']}] {name}: {row['detail']}")

    with open("/tmp/test_matrix_profiles_result.json", "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=1)
    print(json.dumps(
        {p: {"passed": s["passed"], "failed": s["failed"], "total": s["total"],
             "ner_share": round(s["ner_share"], 3)}
         for p, s in summary.items()},
        ensure_ascii=False,
    ))
    return 0 if all(s["failed"] == 0 for s in summary.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
