#!/usr/bin/env python3
"""Проба ONNX-кандидатов детекции ПДн на срезе hivetrace/pii-bench (S3, spike).

Зачем: продовая детекция — Presidio + три spaCy-модели (~2.4 ГиБ RAM, ~4 ГБ образ,
40–60 с загрузка). Проба отвечает, может ли один компактный ONNX-рантайм дать
сопоставимое качество на том же наборе, на котором измерен наш стек
(presidio/tests/benchmark_pii.py, тот же датасет hivetrace/pii-bench, 1810
примеров, то же строгое спан-совпадение и тот же TYPE_MAP).

Кандидаты (все с пермиссивными лицензиями, веса запускаются локально без GPU):
  llaim           — Kostya165/ru-legal-ner-ONNX (rubert-tiny2, 29M, 111 МБ, MIT);
                    запускается бандлованным llaim_ner.py из репо модели;
  rubert-pii      — lockR/rubert-base-pii-ner-onnx (экспорт redmadrobot-rnd/
                    rubert-base-pii-ner, ruBERT-base, fp32 678 МБ, Apache-2.0);
  gliner          — juampahc/gliner_multi-v2.1-onnx (zero-shot multilingual,
                    XLM-R/deberta-based, fp32 1.16 ГБ, Apache-2.0), библиотека gliner;
  privacy-filter  — openai/privacy-filter (движок `onnx`-пресета PrivAiTe;
                    здесь через официальный пакет opf: local PyTorch runtime,
                    Apache-2.0; PrivAiTe в проде гоняет туже модель как ONNX q4).

Методика (как в benchmark_pii.py):
- спан-метрика строгая: TP = точное совпадение (start, end, тип);
- TYPE_MAP тот же; CVC/TOKEN не маппим; предсказания типов вне датасетовой
  таксономии не считаются FP;
- увязка таксономий кандидата с bench — таблицей PRED_MAP ниже:
  у каждого предсказанного типа список типов bench, в которые он переводится
  (например у rubert-модели ФИО размечено тремя спанами FIRST/LAST/MIDDLE —
  соседние склеиваются в один NAME; у privacy-filter account_number укрывает
  все числовые идентификаторы — TP считается при совпадении границ с любым
  из них). Правила склейки задокументированы в
  docs/ONNX-DETECTION-RESEARCH.md и применяются одинаково ко всем примерам.

Дополнительно замеряем: латентность p50/p95 на тексте ~2 КБ (тот же текст, что
в latency_probe), пиковую RAM процесса, время загрузки модели и время до
первого предсказания (холодный старт).

Запуск (в sidecar-контейнере на стенде, НЕ в продовом образе; см.
docs/ONNX-DETECTION-RESEARCH.md §«Как запускать»):
  docker exec pii-onnx-probe python /probe/onnx_probe.py --candidate llaim

Переменные окружения:
  PROBE_DIR   — корень с моделями и кэшем датасета (/probe);
  LIMIT       — прогнать первые N примеров (0 = все 1810);
  LAT_RUNS    — число замеров латентности на тексте ~2 КБ (по умолчанию 21).

Печатает один JSON (в stderr — прогресс).
"""

from __future__ import annotations

import argparse
import json
import os
import resource
import statistics
import sys
import time
from collections import defaultdict

PROBE_DIR = os.environ.get("PROBE_DIR", "/probe")
LIMIT = int(os.environ.get("LIMIT", "0"))
SAMPLE = int(os.environ.get("SAMPLE", "0"))  # стратифицированная выборка: N примеров с равным шагом
LAT_RUNS = int(os.environ.get("LAT_RUNS", "21"))

ROWS_API = "https://datasets-server.huggingface.co/rows"
DATASET = "hivetrace/pii-bench"

# Тот же маппинг, что в benchmark_pii.py (см. обоснование там).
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

# Тот же текст ~2 КБ, что в latency_probe.py.
LATENCY_TEXT = (
    "Клиент: Иванов Пётр Сергеевич, паспорт 4505 678901, ИНН 7707083893, "
    "СНИЛС 112-233-445 95, телефон +7 (495) 500-55-50, почта ivanov@example.com, "
    "карта 4111 1111 1111 1111, счёт 40702810100000000001, ОГРН 1027700132195, "
    "ОГРНИП 304500116000157, адрес: г. Москва, ул. Тверская, д. 1. "
    "Дополнительный текст для объёма. "
) * 6

# ======================================================================
# Адаптеры кандидатов. Каждый даёт предсказания в терминах bench-типов:
# predict(text) -> [(start, end, bench_type)].
# PRED_MAP: тип кандидата -> set бенч-типов; пустой set = тип вне
# датасетовой таксономии (не считаем ни TP, ни FP — как в benchmark_pii.py).
# ======================================================================

LLAIM_PRED_MAP = {
    "PER": {"PERSON"},
    "ADDRESS": {"LOCATION"},
    "INN": {"INN_RU"},
    "OGRN": ("OGRN", "OGRNIP"),  # у модели один тип на 13/15-значный код
    "SNILS": {"SNILS"},
    "PASSPORT": {"PASSPORT_RF"},
    "PHONE": {"PHONE_RF"},
    "EMAIL": {"EMAIL_ADDRESS"},
    # вне датасетовой таксономии pii-bench — игнорируем:
    "ORG": set(), "DATE": set(), "POSITION": set(), "CASE_NUMBER": set(),
    "BANK_ACCOUNT": set(),
}

# rubert-pii: ФИО размечено тремя классами, адрес — иерархией классов;
# соседние спаны одной группы склеиваются в один предсказанный спан.
RUBERT_NAME_GROUP = ["FIRST_NAME", "LAST_NAME", "MIDDLE_NAME"]
RUBERT_ADDR_GROUP = ["COUNTRY", "REGION", "DISTRICT", "CITY", "STREET", "HOUSE"]
RUBERT_PRED_MAP = {
    # предикт выдаёт уже нашу таксономию (PERSON/LOCATION после склейки групп)
    "PERSON": {"PERSON"},
    "LOCATION": {"LOCATION"},
    "FIRST_NAME": {"PERSON"}, "LAST_NAME": {"PERSON"}, "MIDDLE_NAME": {"PERSON"},
    "COUNTRY": {"LOCATION"}, "REGION": {"LOCATION"}, "DISTRICT": {"LOCATION"},
    "CITY": {"LOCATION"}, "STREET": {"LOCATION"}, "HOUSE": {"LOCATION"},
    "PASSPORT": {"PASSPORT_RF"},
    "INN": {"INN_RU"},
    "SNILS": {"SNILS"},
    "CREDIT_CARD": {"CREDIT_CARD"},
    "PHONE": {"PHONE_RF"},
    "EMAIL": {"EMAIL_ADDRESS"},
    # вне таксономии bench:
    "OMS": set(), "DRIVER_LICENSE": set(), "MILITARY_ID": set(),
    "BIRTH_CERTIFICATE": set(), "URL": set(), "IP_ADDRESS": set(),
}

# gliner: zero-shot, типы задаём текстом (eng — так модель обучалась).
GLINER_LABELS = [
    "person", "location", "phone", "email",
    "passport number", "tax identification number", "social insurance number",
    "state registration number", "bank card number", "KPP",
]
GLINER_PRED_MAP = {
    "person": {"PERSON"},
    "location": {"LOCATION"},
    "phone": {"PHONE_RF"},
    "email": {"EMAIL_ADDRESS"},
    "passport number": {"PASSPORT_RF"},
    "tax identification number": {"INN_RU"},
    "social insurance number": {"SNILS"},
    "state registration number": ("OGRN", "OGRNIP"),
    "bank card number": {"CREDIT_CARD"},
    "KPP": {"KPP"},
}

# privacy-filter: 8 категорий; account_number укрывает числовые идентификаторы
# (паспорт/ИНН/...), поэтому TP — при совпадении границ с любым из них.
PF_PRED_MAP = {
    "private_person": {"PERSON"},
    "private_address": {"LOCATION"},
    "private_phone": {"PHONE_RF"},
    "private_email": {"EMAIL_ADDRESS"},
    "account_number": ("INN_RU", "SNILS", "OGRN", "OGRNIP", "PASSPORT_RF",
                       "CREDIT_CARD"),
    "private_date": set(), "private_url": set(), "secret": set(),
}

def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def load_dataset(path: str) -> list[dict]:
    """Тот же даунлоад, что в benchmark_pii.py (datasets-server JSON API), c ретраями."""
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    import urllib.request

    def get(url, tries=5):
        last = None
        for attempt in range(tries):
            try:
                with urllib.request.urlopen(url, timeout=180) as r:
                    return json.loads(r.read().decode())
            except Exception as e:  # noqa: BLE001 — любой сбой = retry
                last = e
                log(f"  … datasets-server retry {attempt + 1}/{tries}: {e}")
                time.sleep(3 * (attempt + 1))
        raise RuntimeError(f"запрос {url} не удался: {last}")

    rows = []
    for split in ("entity", "domain"):
        offset, total = 0, None
        while total is None or offset < total:
            d = get(
                f"{ROWS_API}?dataset={DATASET}&config=default&split={split}"
                f"&offset={offset}&length=100"
            )
            total = d["num_rows_total"]
            for row in d["rows"]:
                rows.append({"split": split, **row["row"]})
            offset += 100
    with open(path, "w", encoding="utf-8") as f:
        json.dump(rows, f, ensure_ascii=False)
    return rows


def gold_spans(row: dict) -> set[tuple[int, int, str]]:
    return {
        (e["start"], e["end"], TYPE_MAP[e["type"]])
        for e in row["entities"] if e["type"] in TYPE_MAP
    }


def results_to_preds(results, pred_map: dict) -> list[tuple[int, int, tuple[str, ...]]]:
    """Перевод предсказаний кандидата в bench-типы.

    Возвращает (start, end, варианты_типов). У типа кандидата с несколькими
    bench-типами (OGRN/OGRNIP у LLAIM/GLiNER, account_number у privacy-filter)
    тип уточняется по золоту: если границы совпали с золотым спаном одного из
    вариантов — TP этого типа; иначе FP считается ОДИН РАЗ, у первого варианта
    (документировано в docs/ONNX-DETECTION-RESEARCH.md: бесконтрольное
    дублирование предсказания по всем вариантам завышало бы FP). Типы вне
    датасетовой таксономии (пустой set в pred_map) отбрасываются полностью —
    как в benchmark_pii.py предсказания типов вне таксономии не считаются FP.
    """
    preds = []
    for start, end, label in results:
        types = tuple(pred_map.get(label, set()))
        if types:
            preds.append((start, end, types))
    return preds


def metric(rows, predict, pred_map):
    """Строгая спан-метрика. Возвращает счётчики по типам и overall.

    TP = точное совпадение границ с золотым спаном типа из вариантов
    предсказания. FP: одно предсказание без точного совпадения — один FP,
    приписанный первому варианту типа (см. results_to_preds); FP также
    засчитывается, если границы совпали с золотом типа, которого нет в
    вариантах (неверный тип). FN — золотые спаны без совпадения.
    """
    stats = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    t_metric = time.perf_counter()
    for i, row in enumerate(rows, 1):
        if i % 100 == 0 or i == len(rows):
            log(f"  … {i}/{len(rows)}, {time.perf_counter() - t_metric:.0f}с")
        gold = gold_spans(row)
        preds = results_to_preds(predict(row["text"]), pred_map)
        matched = set()
        for ps, pe, types in preds:
            hit = next((t for s, e, t in gold if s == ps and e == pe and t in types),
                       None)
            if hit is not None:
                stats[hit]["tp"] += 1
                matched.add((ps, pe, hit))
            else:
                # FP один раз, в первому (предсказанному) варианту типа —
                # как в baseline-бенчмарке, где FP считаются в типе предсказания
                stats[types[0]]["fp"] += 1
        for s, e, t in gold:
            if (s, e, t) not in matched:
                stats[t]["fn"] += 1
    # overall — сумма по типам
    all_counts = {"tp": 0, "fp": 0, "fn": 0}
    for t, st in stats.items():
        all_counts["tp"] += st["tp"]
        all_counts["fp"] += st["fp"]
        all_counts["fn"] += st["fn"]
    stats["_all"] = all_counts
    return stats


def prf(s):
    tp, fp, fn = s["tp"], s["fp"], s["fn"]
    p = tp / (tp + fp) if tp + fp else float("nan")
    r = tp / (tp + fn) if tp + fn else float("nan")
    f1 = 2 * p * r / (p + r) if p + r > 0 else float("nan")
    return p, r, f1


# ---------------------------------------------------------------- adapter impls

def chunk_text(text: str, max_chars: int) -> list[tuple[int, str]]:
    """Чанкинг по границам предложений, для моделей с лимитом длины."""
    if len(text) <= max_chars:
        return [(0, text)]
    out, start, n = [], 0, len(text)
    while start < n:
        end = min(start + max_chars, n)
        if end < n:
            cut = max(text.rfind(". ", start, end), text.rfind("\n", start, end),
                      text.rfind("; ", start, end))
            if cut <= start:
                cut = end
            else:
                cut += 1
        else:
            cut = end
        out.append((start, text[start:cut]))
        start = cut
    return out


# --- llaim: бандлованный llaim_ner.py из репо модели (chunking + постобработка
# в нём же; мы только маппим типы). Модель должна лежать в $PROBE_DIR/models/llaim.

def make_llaim():
    model_dir = os.path.join(PROBE_DIR, "models", "llaim")
    sys.path.insert(0, model_dir)
    import llaim_ner  # из репо Kostya165/ru-legal-ner-ONNX

    tok, ner = llaim_ner.load(model_dir)

    def predict(text):
        out = []
        for e in llaim_ner.extract(text, tok, ner):
            out.append((e["start"], e["end"], e["label"]))
        return out

    return predict, {"mappings": LLAIM_PRED_MAP}


# --- rubert-pii (lockR): onnxruntime + BERT-токенайзер, свой greedy-BIO декод.

def make_rubert_pii2(variant: str = "fp32"):
    model_dir = os.path.join(PROBE_DIR, "models", "rubert-pii")
    import numpy as np
    import onnxruntime as ort
    from transformers import AutoTokenizer

    tok = AutoTokenizer.from_pretrained(model_dir)
    fname = "model.optimized.fp32.onnx" if variant == "fp32" else "model.optimized.fp16.onnx"
    sess = ort.InferenceSession(os.path.join(model_dir, fname),
                                providers=["CPUExecutionProvider"])
    cfg = json.load(open(os.path.join(model_dir, "config.json"), encoding="utf-8"))
    id2label = {int(k): v for k, v in cfg["id2label"].items()}
    inp_names = {i.name for i in sess.get_inputs()}

    def predict(text):
        raw = []  # (s, e, класс)
        for off, chunk in chunk_text(text, 1500):
            enc = tok(chunk, return_offsets_mapping=True, truncation=True,
                      max_length=512)
            ids = enc["input_ids"]
            if not ids:
                continue
            feed = {"input_ids": np.array([ids], dtype=np.int64),
                    "attention_mask": np.array([enc["attention_mask"]], dtype=np.int64)}
            if "token_type_ids" in inp_names:
                feed["token_type_ids"] = np.array(
                    [enc.get("token_type_ids", [0] * len(ids))], dtype=np.int64)
            logits = sess.run(None, feed)[0][0]
            for i, (s, e) in enumerate(enc["offset_mapping"]):
                if s == e:
                    continue
                lab = id2label[int(logits[i].argmax())]
                if lab != "O":
                    raw.append((off + s, off + e, lab.replace("B-", "").replace("I-", "")))
        raw = sorted(set(raw))

        # Важно: этому экспорту в каждом токене сущности ставится B-метка
        # (без I-), поэтому соседние токены одного класса склеиваются, пока
        # между ними только пробел или один дефис (номера телефонов/карт/ИНН
        # с разделителями). ФИО склеивается из 3 классов, адрес — из 6.

        def merge_same_class(cl):
            items = sorted((s, e) for s, e, c in raw if c == cl)
            out, cur_s, cur_e = [], None, None
            for s, e in items:
                if cur_e is not None and s > cur_e and \
                        set(text[cur_e:s]) > set(" -"):
                    out.append((cur_s, cur_e, cl))
                    cur_s, cur_e = s, e
                else:
                    cur_s = s if cur_e is None else cur_s
                    cur_e = max(cur_e or e, e)
            if cur_e is not None:
                out.append((cur_s, cur_e, cl))
            return out

        def merge_group(group_classes, out_type):
            items = sorted((s, e) for s, e, c in raw if c in group_classes)
            out, cur_s, cur_e = [], None, None
            for s, e in items:
                if cur_e is not None and s > cur_e and \
                        set(text[cur_e:s]) - set(" \n\r\t,.-"):
                    out.append((cur_s, cur_e, out_type))
                    cur_s, cur_e = s, e
                else:
                    cur_s = s if cur_e is None else cur_s
                    cur_e = max(cur_e or e, e)
            if cur_e is not None:
                out.append((cur_s, cur_e, out_type))
            return out

        grouped = set(RUBERT_NAME_GROUP) | set(RUBERT_ADDR_GROUP)
        out = []
        for cl in sorted({c for _, _, c in raw}):
            if cl in grouped:
                continue
            out.extend(merge_same_class(cl))
        out.extend(merge_group(set(RUBERT_NAME_GROUP), "PERSON"))
        out.extend(merge_group(set(RUBERT_ADDR_GROUP), "LOCATION"))
        return sorted(set(out))

    return predict, {"mappings": RUBERT_PRED_MAP}


# --- gliner: библиотека gliner + ONNX-веса.

def make_gliner(threshold: float = None):
    threshold = float(os.environ.get("GLINER_THRESHOLD", "0.5")) if threshold is None else threshold
    from gliner import GLiNER

    model = GLiNER.from_pretrained(
        os.path.join(PROBE_DIR, "models", "gliner"),
        load_onnx_model=True,
        load_tokenizer=True,
        onnx_model_file="model.onnx",
    )

    def predict(text):
        out = []
        for off, chunk in chunk_text(text, 1200):
            for ent in model.predict_entities(chunk, GLINER_LABELS,
                                              threshold=threshold, flat_ner=True):
                out.append((off + ent["start"], off + ent["end"], ent["label"]))
        # dedup на границах чанков
        return sorted(set(out))

    return predict, {"mappings": GLINER_PRED_MAP, "labels": GLINER_LABELS,
                     "threshold": threshold}


# --- privacy-filter: путь из официальной карточки openai/privacy-filter —
# transformers pipeline (torch, bf16, native-реализация OpenAIPrivacyFilter
# в transformers 5.x). PrivAiTe в проде гоняет эту же модель как ONNX q4 со
# своим viterbi-декодером; здесь — трансформерсовый рантайм (argmax+BIOES),
# поэтому цифры качества/латентности — не 1:1 с пресетом `onnx` PrivAiTe.

def make_privacy_filter():
    from transformers import pipeline

    clf = pipeline(task="token-classification",
                   model=os.path.join(PROBE_DIR, "models", "privacy-filter"),
                   device="cpu", aggregation_strategy="simple")

    def predict(text):
        spans = []
        for r in clf(text):
            spans.append([int(r["start"]), int(r["end"]), r["entity_group"]])
        # 1) смежные фрагменты одного класса склеиваются (токенизатор режет
        #    адрес/номер на куски, "simple"-агрегация склеивает не всё);
        # 2) ведущие/хвостовые пробелы подрезаются — как в родном рантайме
        #    opf (trim_span_whitespace=True), иначе строгие границы ломаются
        #    на один символ.
        spans.sort()
        merged = []
        for s, e, l in spans:
            if merged and merged[-1][2] == l and s <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], e)
            else:
                merged.append([s, e, l])
        out = []
        for s, e, l in merged:
            while s < e and text[s].isspace():
                s += 1
            while e > s and text[e - 1].isspace():
                e -= 1
            if e > s:
                out.append((s, e, l))
        return out

    return predict, {"mappings": PF_PRED_MAP}


CANDIDATES = {
    "llaim": make_llaim,
    "rubert-pii": make_rubert_pii2,
    "gliner": make_gliner,
    "privacy-filter": make_privacy_filter,
}
CANDIDATE_INFO = {
    "llaim": {"hf": "Kostya165/ru-legal-ner-ONNX", "base": "cointegrated/rubert-tiny2",
              "license": "MIT", "weights_mb": 111},
    "rubert-pii": {"hf": "lockR/rubert-base-pii-ner-onnx (redmadrobot-rnd/rubert-base-pii-ner)",
                   "base": "ai-forever/ruBert-base", "license": "Apache-2.0",
                   "weights_mb": 678},
    "gliner": {"hf": "juampahc/gliner_multi-v2.1-onnx (urchade/gliner_multi-v2.1)",
               "base": "mdeberta-v3-base", "license": "Apache-2.0",
               "weights_mb": 1160},
    "privacy-filter": {"hf": "openai/privacy-filter (transformers pipeline, torch/bf16)",
                       "base": "gpt-oss-like MoE 1.5B total / 50M active",
                       "license": "Apache-2.0", "weights_mb": 2690},
}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidate", required=True, choices=sorted(CANDIDATES))
    ap.add_argument("--no-latency", action="store_true")
    args = ap.parse_args()

    result = {"candidate": args.candidate, **CANDIDATE_INFO[args.candidate]}

    log(f"[{args.candidate}] загрузка модели…")
    t0 = time.perf_counter()
    predict, meta = CANDIDATES[args.candidate]()
    result["load_s"] = round(time.perf_counter() - t0, 2)

    # время до первого предсказания — практический холодный старт
    t0 = time.perf_counter()
    predict("Иванов Иван Иванович, тел. +7 999 111-22-33")
    result["first_pred_s"] = round(time.perf_counter() - t0, 3)

    if not args.no_latency:
        predict(LATENCY_TEXT)  # прогрев
        timings = []
        for _ in range(LAT_RUNS):
            t = time.perf_counter()
            predict(LATENCY_TEXT)
            timings.append(time.perf_counter() - t)
        timings.sort()
        result["latency_2kb"] = {
            "runs": LAT_RUNS,
            "p50_s": round(statistics.median(timings), 3),
            "p95_s": round(timings[max(0, int(round(0.95 * len(timings))) - 1)], 3),
            "min_s": round(timings[0], 3),
            "max_s": round(timings[-1], 3),
        }

    rows = load_dataset(os.path.join(PROBE_DIR, "data", "pii-bench.json"))
    total_rows = len(rows)
    if SAMPLE:
        step = max(1, total_rows // SAMPLE)
        rows = rows[::step][:SAMPLE]
        result["sample"] = {"of": total_rows, "stride": step, "taken": len(rows)}
    if LIMIT:
        rows = rows[:LIMIT]
    log(f"[{args.candidate}] бенчмарк: {len(rows)} примеров…")
    t0 = time.perf_counter()
    stats = metric(rows, predict, meta.get("mappings", {}))
    result["bench"] = {
        "examples": len(rows),
        "note": "полные 1810" if not SAMPLE else f"выборка {len(rows)} из {total_rows} с шагом {step}",
        "elapsed_s": round(time.perf_counter() - t0, 1),
        "per_type": {},
        "overall": {},
    }
    for bench_t in TYPE_MAP:
        ours = TYPE_MAP[bench_t]
        p, r, f1 = prf(stats[ours])
        s = stats[ours]
        result["bench"]["per_type"][bench_t] = {
            "P": round(p * 100, 1) if p == p else None,
            "R": round(r * 100, 1) if r == r else None,
            "F1": round(f1 * 100, 1) if f1 == f1 else None,
            "TP": s["tp"], "FP": s["fp"], "FN": s["fn"],
        }
    p, r, f1 = prf(stats["_all"])
    s = stats["_all"]
    result["bench"]["overall"] = {
        "P": round(p * 100, 1) if p == p else None,
        "R": round(r * 100, 1) if r == r else None,
        "F1": round(f1 * 100, 1) if f1 == f1 else None,
        "TP": s["tp"], "FP": s["fp"], "FN": s["fn"],
    }

    result["ram_peak_mib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024

    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
