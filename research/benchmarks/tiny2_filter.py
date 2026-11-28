#!/usr/bin/env python3
"""P1: rubert-tiny2 как precision-фильтр PERSON/LOCATION-спанов (обучение + оценка).

Зачем: NAME F1 анализатора на pii-bench 88.3 (P 80.5 / R 97.8) — 54 ложных
PERSON-спана на 228 золотых. Гипотеза P1: бинарный фильтр «этот спан —
настоящий PERSON/LOCATION или нет», обученный на кандидатах анализатора
(сплит `entity`), отбракует FP и поднимет NAME F1 >= 92 без потери recall.

Протокол (зафиксирован в задании P1):
- вход модели: контекст вокруг спана с маркером границ `левый|СПАН|правый`;
  голова на [CLS], лосс BCE;
- обучение: только сплит `entity`, 80/20 train/val (детерминированно);
  порог подбирается на val и фиксируется;
- оценка: только сплит `domain` (пересечений с entity нет): предсказания
  анализатора прогоняются через фильтр, метрики пересчитываются той же
  строгой спановой метрикой, что в benchmark_pii.py (TP = точное совпадение
  start, end, маппированный тип; TYPE_MAP тот же);
- гард: сколько золотых NAME/ADDRESS-спанов фильтр выкинул вместе с FP.

Вход: tiny2_predictions.json из tiny2_collect.py (полные предсказания
анализатора на обоих сплитах + золото). Запуск на CPU достаточен:
  python tiny2_filter.py --preds tiny2_predictions.json \
      --out tiny2_filter_result.json --ckpt-dir /tmp/tiny2-ckpt
"""

import argparse
import hashlib
import json
import random
import resource
import time

MODEL_NAME = "cointegrated/rubert-tiny2"
MODEL_REVISION = "e8ed3b0c8bbf4fb6984c3de043bf7d2f4e5969ae"
SEED = 42
MAX_LEN = 256      # тексты pii-bench короткие; больше не нужно
WINDOW = 120       # символов контекста слева/справа от спана
MAX_EPOCHS = 6
BATCH = 16
LR = 3e-5
_TH_GRID = [round(0.05 + 0.05 * i, 2) for i in range(19)]
# Маппинг тип->метрике задания: NAME это PERSON, ADDRESS это LOCATION.
DISPLAY = {"PERSON": "NAME", "LOCATION": "ADDRESS"}


def featurize(text: str, start: int, end: int) -> str:
    """Контекст с маркерами границ спана: `левый|СПАН|правый`."""
    left = text[max(0, start - WINDOW):start].strip()
    right = text[end:end + WINDOW].strip()
    return f"{left}|{text[start:end]}|{right}"


# ---------------------------------------------------------------- данные ----

def build_datasets(preds_path: str):
    with open(preds_path, "rb") as f:
        preds_sha = hashlib.sha256(f.read()).hexdigest()
    with open(preds_path, encoding="utf-8") as f:
        data = json.load(f)
    cands, cands_by_row = [], {}
    for r in data["rows"]:
        gold_pl = {(p[0], p[1]) for p in r["gold"] if p[2] in ("PERSON", "LOCATION")}
        row_cands = []
        for start, end, etype, score in r["preds"]:
            if etype not in ("PERSON", "LOCATION"):
                continue
            # label = точное совпадение с золотым PERSON/LOCATION (методика
            # benchmark_pii.py); FP «ул. Гагарина 78 -> PERSON» попадает в 0
            c = {
                "split": r["split"], "id": r["id"], "text": r["text"],
                "start": start, "end": end, "type": etype,
                "label": int((start, end) in gold_pl),
            }
            cands.append(c)
            row_cands.append(c)
        cands_by_row[(r["split"], r["id"])] = row_cands
    train, val = [], []
    for c in cands:
        if c["split"] != "entity":
            continue
        # детерминированный 80/20 ПО СТРОКЕ (по id): все кандидаты одного
        # примера всегда в одной части — иначе текст примера утекает из
        # train в val (сплит по спану это допускал)
        h = int(hashlib.sha1(c["id"].encode()).hexdigest(), 16)
        (val if h % 5 == 0 else train).append(c)
    domain_cands = [c for c in cands if c["split"] == "domain"]
    return data, preds_sha, {
        "train": train, "val": val, "domain": domain_cands,
    }, cands_by_row


# --------------------------------------------------- модель и её скоринг ----

class Model:
    def __init__(self, ckpt_dir: str | None, model_dir: str | None = None,
                 type_tag: bool = True):
        import torch
        self.torch = torch
        #Weights can be a hub name or a local directory (stand has no stable access to HF)
        self.model_path = model_dir or MODEL_NAME
        self.type_tag = type_tag
        self.revision = MODEL_REVISION if model_dir else "hub:latest"
        from transformers import (AutoModelForSequenceClassification,
                                  AutoTokenizer)
        self.tok = AutoTokenizer.from_pretrained(self.model_path)
        self.model = AutoModelForSequenceClassification.from_pretrained(
            self.model_path, num_labels=1)
        self.save_dir = None
        if ckpt_dir:
            self.save_dir = ckpt_dir

    def train(self, train):
        torch = self.torch
        torch.manual_seed(SEED)
        random.seed(SEED)
        self.model.train()
        opt = torch.optim.AdamW(self.model.parameters(), lr=LR)
        for epoch in range(MAX_EPOCHS):
            order = list(range(len(train)))
            random.Random(SEED + epoch).shuffle(order)
            total, n = 0.0, 0
            for i in range(0, len(order), BATCH):
                batch = [train[j] for j in order[i:i + BATCH]]
                enc, labels = self._encode(batch)
                logits = self.model(**enc).logits.squeeze(-1)
                y = torch.tensor(labels)
                loss = torch.nn.functional.binary_cross_entropy_with_logits(
                    logits, y)
                opt.zero_grad()
                loss.backward()
                opt.step()
                total += float(loss) * len(batch)
                n += len(batch)
            print(f"  эпоха {epoch + 1}/{MAX_EPOCHS}: loss {total / n:.4f}",
                  flush=True)
        self.model.eval()

    def _encode(self, items):
        texts = [(f"[{c['type']}] " if self.type_tag else "")
                 + featurize(c["text"], c["start"], c["end"])
                 for c in items]
        labels = [float(c["label"]) for c in items]
        enc = self.tok(texts, truncation=True, max_length=MAX_LEN,
                       padding=True, return_tensors="pt")
        return enc, labels

    def score(self, cands, desc=""):
        """prob -> с ВЕРОЯТНОСТЬЮ того, что спан настоящий PERSON/LOCATION."""
        torch = self.torch
        was_training = self.model.training
        self.model.eval()
        out = []
        for i in range(0, len(cands), BATCH):
            enc, _ = self._encode(cands[i:i + BATCH])
            import torch as _t
            with _t.no_grad():
                logits = self.model(**enc).logits.squeeze(-1)
            out.extend(_t.sigmoid(logits).tolist())
        for c, p in zip(cands, out):
            c["prob"] = p
        if was_training:
            self.model.train()
        print(f"  скоринг {desc}: {len(cands)} кандидатов", flush=True)
        return cands

    def save(self):
        """Чекпойнт вне git (в задании: 111 МБ не коммитим). Возвращает MB."""
        import os
        if not self.save_dir:
            return None
        os.makedirs(self.save_dir, exist_ok=True)
        self.model.save_pretrained(self.save_dir)
        self.tok.save_pretrained(self.save_dir)
        size = sum(os.path.getsize(os.path.join(self.save_dir, f))
                   for f in os.listdir(self.save_dir))
        return size / 1024 / 1024


def pick_threshold(rows_entity_val, cands_by_row, val_cands):
    """Порог на val-сплите entity, зафиксированный до domain.

    Цель — та же, что у задания: максимальный фильтрованный NAME F1 на
    entity-val (симуляция отсева на предсказаниях анализатора), при равенстве
    F1 — больший ADDRESS F1. Параллельно считаем бинарный P/R/F1 фильтра.
    rows_entity_val — только val-примеры entity (train не участвует).
    """
    grid = []
    for t in _TH_GRID:
        ev = evaluate({"rows": rows_entity_val}, cands_by_row, t,
                      splits={"entity"})
        bin_tp = sum(1 for c in val_cands if c["label"] == 1 and c["prob"] >= t)
        bin_fp = sum(1 for c in val_cands if c["label"] == 0 and c["prob"] >= t)
        bin_fn = sum(1 for c in val_cands if c["label"] == 1 and c["prob"] < t)
        p = bin_tp / (bin_tp + bin_fp) if bin_tp + bin_fp else 0.0
        r = bin_tp / (bin_tp + bin_fn) if bin_tp + bin_fn else 0.0
        f1 = 2 * p * r / (p + r) if p + r else 0.0
        grid.append({
            "thr": t, "val_name_f1": ev["per_type"]["NAME"]["after"]["f1"],
            "val_addr_f1": ev["per_type"]["ADDRESS"]["after"]["f1"],
            "val_overall_f1": ev["overall"]["after"]["f1"],
            "val_gold_dropped": ev["dropped_gold_count"],
            "binary_f1": round(f1, 4),
        })
    def _key(g):
        # NaN/None (нет TP при высоких порогах) -> 0
        f1_n = g["val_name_f1"]
        f1_a = g["val_addr_f1"]
        return (f1_n or 0.0, f1_a or 0.0)

    best = max(grid, key=_key)
    return best["thr"], grid


# ---------------------------------------------------------------- оценка ----

def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else float("nan")
    r = tp / (tp + fn) if tp + fn else float("nan")
    f1 = 2 * p * r / (p + r) if p + r > 0 and p == p and r == r else float("nan")
    return p, r, f1


def evaluate(data, cands_by_row, thr, splits=frozenset({"domain"})):
    """Та же строгая спановая метрика, что в benchmark_pii.py, до/после фильтра.

    Фильтр выкидывает предсказанный PERSON/LOCATION-спан при prob < thr;
    остальные типы не трогает. splits задаёт, по каким примерам считать
    (domain — финальная оценка, entity — выбор порога).
    """
    import math

    def _r(x):
        return None if x != x else round(x * 100, 1)

    stats = {k: {t: {"tp": 0, "fp": 0, "fn": 0}
                 for t in ("PERSON", "LOCATION")}
             for k in ("before", "after")}
    overall = {k: {"tp": 0, "fp": 0, "fn": 0} for k in ("before", "after")}
    dropped = []
    for r in data["rows"]:
        if r["split"] not in splits:
            continue
        # "после": все предсказания анализатора минус выкинутые фильтром
        # PERSON/LOCATION. Остальные типы фильтр не трогает.
        dropped_keys = {(c["start"], c["end"], c["type"])
                        for c in cands_by_row[(r["split"], r["id"])]
                        if c["prob"] < thr}
        kept = {tuple(p[:3]) for p in r["preds"]} - dropped_keys
        pred = {tuple(p[:3]) for p in r["preds"]}
        gold = {(p[0], p[1], p[2]) for p in r["gold"]}
        for name, kept_set in (("before", pred), ("after", kept)):
            tp_all = len(gold & kept_set)
            overall[name]["tp"] += tp_all
            overall[name]["fp"] += len(kept_set) - tp_all
            overall[name]["fn"] += len(gold) - tp_all
            for t in ("PERSON", "LOCATION"):
                g = {s for s in gold if s[2] == t}
                p_ = {s for s in kept_set if s[2] == t}
                stats[name][t]["tp"] += len(g & p_)
                stats[name][t]["fp"] += len(p_ - g)
                stats[name][t]["fn"] += len(g - p_)
        for c in cands_by_row[(r["split"], r["id"])]:
            if c["prob"] < thr and c["label"] == 1:
                dropped.append({
                    "id": r["id"], "span": r["text"][c["start"]:c["end"]],
                    "type": c["type"], "prob": round(c["prob"], 4),
                })
    out = {"per_type": {}, "overall": {}}
    for name in ("before", "after"):
        for t in ("PERSON", "LOCATION"):
            p, r_, f = prf(**stats[name][t])
            out["per_type"].setdefault(DISPLAY[t], {})[name] = {
                **stats[name][t], "p": _r(p), "r": _r(r_), "f1": _r(f)}
        p, r_, f = prf(**overall[name])
        out["overall"][name] = {**overall[name], "p": _r(p), "r": _r(r_),
                                "f1": _r(f)}
    out["dropped_gold_spans"] = dropped
    out["dropped_gold_count"] = len(dropped)
    return out


def measure_latency(model, cands, n_limit=100):
    """Латентность одного спана, batch=1, torch fp32, CPU (как в проде)."""
    torch = model.torch
    import statistics
    times = []
    with torch.no_grad():
        for c in cands[:n_limit]:
            enc = model.tok(featurize(c["text"], c["start"], c["end"]),
                            truncation=True, max_length=MAX_LEN,
                            return_tensors="pt")
            t0 = time.perf_counter()
            torch.sigmoid(model.model(**enc).logits.squeeze(-1))
            times.append((time.perf_counter() - t0) * 1000)
    times.sort()
    return {
        "n": len(times), "batch": 1, "dtype": "float32", "device": "cpu",
        "p50_ms": round(statistics.median(times), 1),
        "p95_ms": round(times[int(len(times) * 0.95) - 1], 1),
    }


def main() -> None:
    global MAX_EPOCHS
    ap = argparse.ArgumentParser()
    ap.add_argument("--preds", required=True,
                    help="tiny2_predictions.json из tiny2_collect.py")
    ap.add_argument("--out", default="tiny2_filter_result.json")
    ap.add_argument("--ckpt-dir", default="")
    ap.add_argument("--model-dir", default="",
                    help="локальный каталог весов модели (иначе — с HuggingFace)")
    ap.add_argument("--epochs", type=int, default=MAX_EPOCHS)
    ap.add_argument("--no-type-tag", action="store_true",
                    help="не добавлять [PERSON]/[LOCATION] во вход модели")
    ap.add_argument("--threshold", type=float, default=None,
                    help="зафиксированный порог (иначе — подбор на entity-val)")
    args = ap.parse_args()
    MAX_EPOCHS = args.epochs
    import torch
    import transformers

    print(f"[1/6] данные из {args.preds}")
    data, preds_sha, ds, cands_by_row = build_datasets(args.preds)
    print(f"  candidates: train {len(ds['train'])}, val {len(ds['val'])}, "
          f"domain {len(ds['domain'])}")
    print(f"  train pos/neg: "
          f"{sum(c['label'] for c in ds['train'])}/"
          f"{sum(1 - c['label'] for c in ds['train'])}, val pos/neg: "
          f"{sum(c['label'] for c in ds['val'])}/"
          f"{sum(1 - c['label'] for c in ds['val'])}")

    print(f"[2/6] модель {MODEL_NAME}")
    model = Model(args.ckpt_dir or None, args.model_dir or None,
                  type_tag=not args.no_type_tag)
    print(f"  revision {model.revision}")

    print("[3/6] обучение на entity-train")
    t0 = time.time()
    model.train(ds["train"])
    train_s = round(time.time() - t0, 1)
    ckpt_mb = model.save()
    print(f"  обучение {train_s} с, чекпойнт {ckpt_mb and round(ckpt_mb)} МиБ "
          f"-> {model.save_dir or '-'}")

    print("[4/6] порог на entity-val")
    model.score(ds["val"], "val")
    val_ids = {c["id"] for c in ds["val"]}
    rows_val = [r for r in data["rows"]
                if r["split"] == "entity" and r["id"] in val_ids]
    if args.threshold is not None:
        thr = args.threshold
        grid = []
    else:
        thr, grid = pick_threshold(rows_val, cands_by_row, ds["val"])
    best = next((g for g in grid if g["thr"] == thr), {}) if grid else {}
    print(f"  порог {thr} (val: NAME F1 {best.get('val_name_f1')}, "
          f"binary F1 {best.get('binary_f1')}, золотых выкинуто "
          f"{best.get('val_gold_dropped')})")

    print("[5/6] оценка на domain")
    model.score(ds["domain"], "domain")
    res = evaluate(data, cands_by_row, thr, splits={"domain"})
    for t in ("NAME", "ADDRESS"):
        print(f"  {t}: до F1 {res['per_type'][t]['before']['f1']} "
              f"-> после {res['per_type'][t]['after']['f1']} "
              f"(P {res['per_type'][t]['before']['p']} -> "
              f"{res['per_type'][t]['after']['p']}, "
              f"R {res['per_type'][t]['before']['r']} -> "
              f"{res['per_type'][t]['after']['r']})")
    print(f"  overall 11 типов: до F1 {res['overall']['before']['f1']} "
          f"-> после {res['overall']['after']['f1']}")
    print(f"  гард: золотых NAME/ADDRESS выкинуто {res['dropped_gold_count']}")
    for d in res["dropped_gold_spans"][:10]:
        print(f"    выкинут золотой {d['type']} «{d['span']}» prob {d['prob']}")

    print("[6/6] латентность")
    lat = measure_latency(model, ds["domain"])
    print(f"  p50 {lat['p50_ms']} мс, p95 {lat['p95_ms']} мс на спан")

    verdict = "не сработало" if res["per_type"]["NAME"]["after"]["f1"] < 90 else (
        "опция в документе" if res["per_type"]["NAME"]["after"]["f1"] < 92
        else "готовим интеграцию")
    result = {
        "_about": (
            "P1: rubert-tiny2 как precision-фильтр PERSON/LOCATION-спанов. "
            "Обучение на кандидатах анализатора сплита entity (80/20), порог "
            "на val, оценка строго на domain. Метрика — строгая спановая "
            "(benchmark_pii.py). Критерии задания: <90 тема закрыта, 90–92 "
            "опция, >=92 готовим интеграцию."),
        "model": MODEL_NAME, "model_revision": model.revision,
        "dataset": "hivetrace/pii-bench",
        "preds_sha256": preds_sha,
        "versions": {"torch": torch.__version__,
                     "transformers": transformers.__version__,
                     "python": __import__("sys").version.split()[0]},
        "seed": SEED, "max_len": MAX_LEN, "window_chars": WINDOW,
        "epochs": MAX_EPOCHS, "batch": BATCH, "lr": LR,
        "candidates": {"train": len(ds["train"]), "val": len(ds["val"]),
                       "domain": len(ds["domain"])},
        "threshold": {"value": thr,
                      "selection": "max фильтрованного NAME F1 на entity-val",
                      "val_best": best, "grid": grid},
        "type_tag": model.type_tag,
        "training_seconds": train_s,
        "ckpt": {"dir": model.save_dir,
                 "size_mb": ckpt_mb and round(ckpt_mb, 1)},
        "latency_per_span": lat,
        "ram_peak_gb": round(resource.getrusage(
            resource.RUSAGE_SELF).ru_maxrss / 1024 / 1024, 2),
        "result": res,
        "verdict": verdict,
    }
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print(f"результат -> {args.out}; вердикт: {verdict}")


if __name__ == "__main__":
    main()
