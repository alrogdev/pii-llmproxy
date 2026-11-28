#!/usr/bin/env python3
"""Наши цифры на бенчмарке PrivAiTe (их методика, их набор).

Зачем: PrivAiTe публикует сравнение, где у строки `presidio-baseline` (в их
README — «LiteLLM Presidio guardrail») recall 70.3% (span) / 65.3% (strict),
а у их пресета onnx — 84.5% / 80.6% (фигурирующие в их доках 84.9% / 81.0% —
вариант q4f16 той же модели). Читатель может сравнить эти цифры с нашими 93.2%
на hivetrace/pii-bench — сравнение некорректно, и для честности в public docs
нужен наш результат на ИХ наборе с ИХ метрикой.

Проверка предпосылок по первоисточнику (privaite-bench @ 3943dd5,
docs/comparison.md и README @ d6cdf0c репо crp4222/PrivAiTe):
- recall мерился НЕ «на 14 кейсах»: 14 — это число ЧИСТЫХ документов (без ПДн),
  на которых считали false positives (столбец «3 / 14»). Recall — на 120
  документах AI4Privacy pii-masking-200k (столбцы «458 PII items») на
  4 языках (en, fr, de, it);
- строка «presidio-baseline» 70.3/65.3 — vanilla Microsoft Presidio в процессе
  (AnalyzerEngine + AnonymizerEngine напрямую, solutions/solutions.py:108-150),
  НЕ через живой прокси: их README @ d6cdf0c:152 зовёт её «LiteLLM Presidio
  guardrail» и «REAL integration», но код на запиненном коммите — in-process.
  Гоняли «at genuine best config»: per-document language и полный
  набор сущностей;
- span-совпадение: спан засчитан, если его точная строка целиком исчезла из
  замаскированного вывода (верхняя граница);
- strict-совпадение: каждый «значимый» токен спана (regex `\\w+`, длина >=4)
  отсутствует в выводе; если таких токенов нет — совпадение по целой строке
  (solutions/compare.py::_caught_token_level);
- FP на чистых документах: у них считаются «замаскированные значения»; у нас
  эквивалент — уникальные спаны детекции (dedupe по (start, end)), т.к. каждый
  обнаруженный спан guardrail превращает в плейсхолдер.

Методика нашего прогона:
- тексты документов НЕ в их репо (датасет без лицензии) — качаются с HuggingFace
  (ai4privacy/pii-masking-200k) по зафиксированным в labels id;
- ground truth — их файл labels (120 документов, 458 спанов, 10 аудиторов);
- наш анализатор — как в проде: POST /analyze, language=ru, полный набор
  сущностей (как в benchmark_pii.py); замаскированный текст строим унией
  детекций (перекрытия покрываем целиком — консервативно не занижавать recall);
- наш продукт всегда получает language=ru от LiteLLM (см. analyzer.yaml:
  supported_languages: [ru]) — это честная конфигурация, а не слабость прогона;
  латинские имена/адреса у нас ловит latin_ner (en-модель на латинских
  фрагментах ru-запроса).

Запуск (в контейнере litellm, где доступен анализатор):
  docker cp presidio/tests/bench_compare_privaite.py litellm-litellm-1:/tmp/ && \
    docker exec litellm-litellm-1 python /tmp/bench_compare_privaite.py

Переменные окружения:
  ANALYZER_URL           (по умолч. http://presidio-analyzer:3000)
  PRIVAITE_LABELS_URL    (labels, по умолч. raw.githubusercontent.com pinned)
  PRIVAITE_CLEAN_URL     (14 чистых документов, pinned)
  PRIVAITE_CACHE         (/tmp/privaiTe-cache/) — кэш labels и jsonl HF
  PRIVAITE_OUT           (куда писать итоговый JSON, /tmp/privaiTe_result.json)

Вывод: один JSON на stdout и в файл (см. PRIVAITE_OUT).
"""

import json
import math
import os
import re
import time
import urllib.request

ANALYZER = os.environ.get("ANALYZER_URL", "http://presidio-analyzer:3000")
CACHE = os.environ.get("PRIVAITE_CACHE", "/tmp/privaite-cache")
OUT = os.environ.get("PRIVAITE_OUT", "/tmp/privaite_result.json")

# Зафиксированный коммит privaite-bench: именно в нём живёт UserSet "14 кейсов"
# — 120 документов + 14 чистых; файлы датасетов из репо позже убрали.
PIN = "3943dd53eefea2ca84448839b65ab7ecbb46d6a2"
# NB: URL-литералы — целые и валидные по одной строке: tools/check_links.py
# сканирует ссылки исходников, его регулярка не знает про f-строки и переносы.
LABELS_URL = os.environ.get(
    "PRIVAITE_LABELS_URL",
    "https://raw.githubusercontent.com/crp4222/privaite-bench/3943dd53eefea2ca84448839b65ab7ecbb46d6a2/datasets/comparative_labels.json",
)
CLEAN_URL = os.environ.get(
    "PRIVAITE_CLEAN_URL",
    "https://raw.githubusercontent.com/crp4222/privaite-bench/3943dd53eefea2ca84448839b65ab7ecbb46d6a2/datasets/clean_samples.json",
)

# Тексты документов: HF-датасет без лицензии, качаем оригинальные jsonl по id.
# (Если HF начнёт отдавать resolve-файлы иначе — взять datasets-server /rows.)
HF_DATASET = "https://huggingface.co/datasets/ai4privacy/pii-masking-200k"
HF_FILES = {
    "en": "english_pii_43k.jsonl",
    "fr": "french_pii_62k.jsonl",
    "de": "german_pii_52k.jsonl",
    "it": "italian_pii_50k.jsonl",
}
# Сущности: тот же полный список, что и в benchmark_pii.py (продовая конфигурация).
ALL_ENTITIES = [
    "PERSON", "LOCATION", "EMAIL_ADDRESS", "CREDIT_CARD", "IP_ADDRESS",
    "INN_RU", "SNILS", "OGRN", "OGRNIP", "PASSPORT_RF", "PHONE_RF",
    "BANK_ACCOUNT_RF", "KPP", "ORGANIZATION", "API_KEY", "SECRET_TOKEN",
    "DB_DSN", "PRIVATE_KEY", "ENCODED_BLOB",
]

_TOKEN = re.compile(r"\w+")


def http_bytes(url: str, timeout: int = 600) -> bytes:
    """GET c одним ретраем; кэша на уровне вызова нет — кэш в файлах."""
    last = None
    for _ in range(2):
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r:
                return r.read()
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(5)
    raise RuntimeError(f"GET {url}: {last}")


def cached(name: str, url: str, decode: bool = True):
    import pathlib
    p = pathlib.Path(CACHE) / name
    if p.exists():
        return p.read_text(encoding="utf-8") if decode else p.read_bytes()
    p.parent.mkdir(parents=True, exist_ok=True)
    data = http_bytes(url)
    p.write_bytes(data)
    return data.decode(encoding="utf-8") if decode else data


def caught_token_level(pii: str, out_text: str) -> bool:
    r"""Строгое совпадение — реализация их _caught_token_level (переписана 1:1):
    каждый >=4-символьный \w+-токен должен исчезнуть; иначе — целая строка."""
    tokens = [t for t in _TOKEN.findall(pii) if len(t) >= 4]
    if not tokens:
        return pii not in out_text
    return all(t not in out_text for t in tokens)


def wilson(p_hits: int, n: int, z: float = 1.96):
    if n == 0:
        return None, None
    p = p_hits / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return round(100 * (c - h), 1), round(100 * (c + h), 1)


def analyze(text: str):
    res = None
    req = urllib.request.Request(
        f"{ANALYZER}/analyze",
        data=json.dumps({"text": text, "language": "ru", "entities": ALL_ENTITIES}).encode(),
        headers={"Content-Type": "application/json"},
    )
    last = None
    for _ in range(3):
        try:
            with urllib.request.urlopen(req, timeout=180) as r:
                res = json.loads(r.read().decode())
                break
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(2)
    if res is None:
        raise RuntimeError(f"/analyze не ответил: {last}")
    # спаны (start, end, тип) как их отдал анализатор — без дедупликации;
    # склейку пересечений в маску делает masked_text() ниже (консервативно:
    # покрываем всё, что детектировано).
    return [{"start": r["start"], "end": r["end"], "type": r["entity_type"]} for r in res]


def masked_text(text: str, spans) -> tuple[str, int]:
    """Слить пересекающиеся спаны и заменить каждый на <TYPE>; возвращает
    замаскированный текст и число замаскированных (слившихся) значений."""
    if not spans:
        return text, 0
    spans = sorted(spans, key=lambda s: (s["start"], s["end"]))
    merged = []
    for s in spans:
        if merged and s["start"] < merged[-1]["end"]:
            prev = merged[-1]
            prev["end"] = max(prev["end"], s["end"])
            prev["types"].add(s["type"])
        else:
            merged.append({"start": s["start"], "end": s["end"], "types": {s["type"]}})
    out = []
    pos = 0
    for m in merged:
        out.append(text[pos:m["start"]])
        out.append("<" + "-".join(sorted(m["types"])) + ">")
        pos = m["end"]
    out.append(text[pos:])
    return "".join(out), len(merged)


def main() -> None:
    labels_raw = cached("comparative_labels.json", LABELS_URL)
    clean_raw = cached("clean_samples.json", CLEAN_URL)
    data = json.loads(labels_raw)
    labels = data["labels"] if isinstance(data, dict) else data
    clean_docs = json.loads(clean_raw)

    # id -> текст; качаем по одному jsonl на язык (кэшируется на диск).
    text_by_id: dict[str, str] = {}
    for lang, fname in HF_FILES.items():
        raw = cached(fname, HF_DATASET + "/resolve/main/" + fname)
        for line in raw.splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            text_by_id[str(row.get("id"))] = row.get("source_text", "")

    corpus = []
    skipped = []
    for entry in labels:
        text = text_by_id.get(str(entry["id"]))
        if text is None:
            skipped.append(entry["id"])
            continue
        corpus.append(
            {"id": str(entry["id"]), "lang": entry.get("lang", "?"), "text": text,
             "expected": entry["expected"]}
        )

    total = caught = caught_strict = 0
    missed = []
    by_lang = {}
    by_type = {}
    clean_fp_docs = 0
    clean_fp_count = 0
    for doc in corpus:
        spans = analyze(doc["text"])
        out_text, _ = masked_text(doc["text"], spans)
        lang = doc["lang"]
        for pii, ptype in doc["expected"].items():
            total += 1
            b = by_lang.setdefault(lang, {"total": 0, "caught": 0})
            b["total"] += 1
            t = by_type.setdefault(ptype, {"total": 0, "caught": 0})
            t["total"] += 1
            hit = pii not in out_text
            hit_s = caught_token_level(pii, out_text)
            if hit:
                caught += 1
                b["caught"] += 1
                t["caught"] += 1
            if hit_s:
                caught_strict += 1
            if not hit:
                missed.append({"id": doc["id"], "lang": lang, "type": ptype, "value": pii})

    for doc in clean_docs:
        spans = analyze(doc["text"])
        _out, n = masked_text(doc["text"], spans)
        clean_fp_count += n
        if n:
            clean_fp_docs += 1

    lo_s, hi_s = wilson(caught, total)
    lo_t, hi_t = wilson(caught_strict, total)
    result = {
        "meta": {
            "their_commit": PIN,
            "their_row": "presidio-baseline (README: LiteLLM Presidio guardrail) 70.3/65.3; "
                         "privaite-onnx 84.5/80.6 (README @ d6cdf0c); 84.9/81.0 — q4f16-вариант "
                         "(текущий main PrivAiTe: llms-full.txt:324 / docs/detection.md:69; "
                         "на d6cdf0c файла нет)",
            "sample": {"docs": len(corpus), "spans": total, "skipped_ids": skipped,
                       "clean_docs_fp": len(clean_docs)},
            "our_analyzer": {"language": "ru", "entities": ALL_ENTITIES,
                             "note": "продовая конфигурация: LiteLLM всегда шлёт ru; "
                                     "латиницу ловит latin_ner (en-модель на латинских фрагментах)"},
            "metric": "span: строка целиком исчезла из маскированного вывода; strict: каждый "
                      "\\\\w+-токен >=4 символов исчез; FP: уникальные детекции на 14 чистых документах",
            "repo_of_this_run": "pii-llmproxy, presidio/tests/bench_compare_privaite.py",
        },
        "span_recall_pct": round(100 * caught / total, 1) if total else None,
        "span_recall_ci95": [lo_s, hi_s],
        "strict_recall_pct": round(100 * caught_strict / total, 1) if total else None,
        "strict_recall_ci95": [lo_t, hi_t],
        "caught_span": caught,
        "caught_strict": caught_strict,
        "total_spans": total,
        "false_positives": {"count": clean_fp_count, "docs_with_fp": clean_fp_docs,
                            "clean_docs": len(clean_docs)},
        "by_lang": {k: {"recall_pct": round(100 * v["caught"] / v["total"], 1) if v["total"] else None,
                        **v} for k, v in sorted(by_lang.items())},
        "by_type": {k: {"recall_pct": round(100 * v["caught"] / v["total"], 1) if v["total"] else None,
                        **v} for k, v in sorted(by_type.items())},
        "missed_spans": missed,
    }
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
