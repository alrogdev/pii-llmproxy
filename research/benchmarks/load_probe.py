#!/usr/bin/env python3
"""M1: воспроизводимый нагрузчик анализатора (research/PERFORMANCE.md).

Запускается отдельным процессом/контейнером (НЕ внутри контейнера анализатора):
docker run --rm --network litellm_default -v /tmp/bench:/app:ro \
  --entrypoint python ghcr.io/berriai/litellm:v1.108.0 /app/load_probe.py ...

Два режима:
  1) латентность по длине:    --count N --length-bytes B            (C=1)
  2) пропускная/очередь:      --duration S --concurrency C

Профиль запроса повторяет прод-конфиг guardrail presidio-pii-ru
(config.yaml:393: language=ru, profile=max по умолчанию, сущности = ключи
pii_entities_config — все MASK, threshold бортовой 0.4 / BANK_ACCOUNT_RF 0.3).

Текст генерируется детерминированно от seed (одинаковые байты между прогонами);
длину режем точно в --length-bytes байтах UTF-8 (0.5/2/8/32/64/200 КБ).
64 и 200 КБ — намеренно: граница чанкинга prezidio_analyze_chunk_size_bytes=65536.

Итог: JSON со всеми прогонами (сырые данные), метаданные (loadavg хоста, URL,
число потоков, время начала/конца). Таблицы в PERFORMANCE.md — производные.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import random
import sys
import threading
import time
import urllib.error
import urllib.request

# Профиль прод-guardrail (см. docstring). strtoset == keys of pii_entities_config.
ENTITIES = [
    "PERSON", "LOCATION", "EMAIL_ADDRESS", "CREDIT_CARD", "IP_ADDRESS",
    "INN_RU", "SNILS", "OGRN", "OGRNIP", "PASSPORT_RF", "PHONE_RF",
    "BANK_ACCOUNT_RF", "API_KEY", "SECRET_TOKEN", "PRIVATE_KEY", "DB_DSN",
    "ENCODED_BLOB",
]

SEED = 20261128

PII_SENTENCES = [
    "Клиент Иванов Пётр Сергеевич, паспорт 4505 678901, ИНН 7707083893, СНИЛС 112-233-445 95, телефон +7 (495) 500-55-50, email ivanov.pps@example.com",
    "Поручитель Смирнова Анна Викторовна, карта 4111 1111 1111 1111, счёт 40702810100000012345, ОГРН 1027700132195, почта a.smirnova@bank.example.org",
    "Заявитель Кузнецов Олег Дмитриевич, ОГРНИП 304500116000157, адрес регистрации: г. Тверь, ул. Советская, д. 12, кв. 345, счёт 40817810099910004444",
    "Контактное лицо: Соколова Мария Ильинична, тел. +7 921 123-45-67, IP-адрес офиса 203.0.113.5, SECRET_TOKEN sk-live-9fj39dh2kdnw82hd",
    "Поручитель Ковалёв Артём Николаевич указал DB_DSN postgres://admin:hunter2@db.example.com:5432/prod и PRIVATE_KEY повышенной чувствительности",
    "Доверенность оформлена на Павлова Елену Андреевну, API_KEY AIzaSyD-1234567890abcdefghijklmnopqrstu, ИНН 502714345678",
]
# доля PII-предложений ~1:10, как согласованный профиль нагрузки
PII_PERIOD = 11
FILLER_SENTENCES = [
    "Договор действует до конца отчётного года и продлевается автоматически, если ни одна из сторон не заявила об обратном.",
    "В случае изменения реквизитов стороны обязуются уведомить друг друга не позднее пяти рабочих дней с даты изменения.",
    "Ответственность за полноту и достоверность переданных сведений несёт сторона, передавшая эти сведения.",
    "Настоящим подтверждаем, что представленные документы соответствуют требованиям законодательства.",
    "Порядок расчётов, штрафы и порядок разрешения споров определяются отдельными приложениями к настоящему соглашению.",
    "Служебная переписка по проекту ведётся в корпоративной системе учёта заявок и хранится в течение установленного срока.",
    "Изменения вносятся в текст соглашения только письменным дополнительным соглашением уполномоченных лиц.",
]


def build_text(length_bytes: int, rng_seed: int = SEED) -> tuple[str, int]:
    """Детерминированный русский текст с редкими ПДн; обрезка точно в length_bytes."""
    if length_bytes is None or length_bytes <= 0:
        raise ValueError("--length-bytes обязателен в режиме построения текста")
    rng = random.Random(rng_seed)
    parts: list[str] = []
    n = 0
    while True:
        if n % PII_PERIOD == 0:
            parts.append(rng.choice(PII_SENTENCES))
        else:
            parts.append(rng.choice(FILLER_SENTENCES))
        n += 1
        s = ". ".join(parts) + "."
        if len(s.encode()) >= length_bytes:
            b = s.encode()[:length_bytes]
            while b and (b[-1] & 0xC0) == 0x80:  # не рвать мультибайт посреди
                b = b[:-1]
            s = b.decode("utf-8", "ignore")
            return s, len(s.encode())


def percentile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return float("nan")
    idx = min(len(sorted_vals) - 1, int(round(q / 100.0 * (len(sorted_vals) - 1))))
    return sorted_vals[idx]


def post(url: str, text: str, timeout: float, mode: str = "analyze", bearer: str = ""):
    if mode == "chat":
        payload = {"model": "echo-model",
                   "messages": [{"role": "user", "content": text}],
                   "max_tokens": 100}
        headers = {"Content-Type": "application/json"}
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
    else:
        payload = {"text": text, "language": "ru", "entities": ENTITIES, "profile": "max"}
        headers = {"Content-Type": "application/json"}
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"), headers=headers,
    )
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode())
            dt = (time.monotonic() - t0) * 1000.0
            if mode == "chat":
                spans = len(body["choices"][0]["message"]["content"]) \
                    if isinstance(body, dict) else -1
            else:
                spans = len(body) if isinstance(body, list) else -1
            return {"latency_ms": round(dt, 2), "status": resp.status,
                    "spans": spans, "error": None}
    except urllib.error.HTTPError as e:
        dt = (time.monotonic() - t0) * 1000.0
        return {"latency_ms": round(dt, 2), "status": e.code, "spans": -1,
                "error": f"HTTP {e.code}: {e.read()[:200]!r}"}
    except Exception as e:  # noqa: BLE001 — сырые данные важнее краткости
        dt = (time.monotonic() - t0) * 1000.0
        return {"latency_ms": round(dt, 2), "status": -1, "spans": -1,
                "error": f"{type(e).__name__}: {e}"}


def read_loadavg() -> dict:
    try:
        with open("/proc/loadavg") as f:
            la = f.read().split()
        with open("/proc/uptime") as f:
            up = f.read()
        ncpu = os.cpu_count() or 0
        return {"host_loadavg_1m": float(la[0]), "host_loadavg_5m": float(la[1]),
                "host_nproc_visible": ncpu, "host_uptime_s": float(up.split()[0])}
    except Exception as e:  # noqa: BLE001
        return {"loadavg_error": str(e)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True, help="полный URL /analyze (или иного эндпоинта)")
    ap.add_argument("--mode", choices=["analyze", "chat"], default="analyze",
                    help="analyze — POST /analyze; chat — OpenAI /v1/chat/completions "
                         "(модель echo-model, тот же текст в messages[0].content)")
    ap.add_argument("--bearer", default="", help="Authorization для --mode chat")
    ap.add_argument("--length-bytes", type=int, default=2048)
    ap.add_argument("--concurrency", "-C", type=int, default=1)
    ap.add_argument("--duration", type=float, default=0.0,
                    help="сек нагружать без остановки (режим 2); 0 = не использовать")
    ap.add_argument("--count", type=int, default=40,
                    help="можно вообще без длительности (режим 1); при duration=0 запускается count заданий")
    ap.add_argument("--warmup", type=int, default=5)
    ap.add_argument("--timeout", type=float, default=300.0)
    ap.add_argument("--json-out", default="/app/out.json")
    ap.add_argument("--note", default="", help="произвольная пометка в метаданные")
    args = ap.parse_args()

    # BYTES = actual — держим точную длину, которую положили в запрос
    text, byte_len = build_text(args.length_bytes)
    requests_meta = {"url": args.url, "length_bytes": byte_len,
                     "length_chars": len(text), "language": "ru",
                     "profile": "max", "n_entities": len(ENTITIES),
                     "entity_set": ENTITIES, "seed": SEED,
                     "concurrency": args.concurrency}

    # прогрев: последовательно, в буст-потоке контейнера, до замера
    warmup = []
    for i in range(args.warmup):
        r = post(args.url, text, args.timeout, args.mode, args.bearer)
        warmup.append(r)
        if r["status"] != 200:
            print(f"warmup[{i}] FAILED: {r}", file=sys.stderr)
            doc = {"ok": False, "stage": "warmup", "warmup": warmup,
                   "meta": requests_meta, **read_loadavg()}
            with open(args.json_out, "w") as f:
                json.dump(doc, f, ensure_ascii=False, indent=1)
            return 2

    results: list[dict] = []
    lock = threading.Lock()
    stop_at = time.monotonic() + args.duration if args.duration > 0 else None
    total = args.count if stop_at is None else 10 ** 12

    def worker(wid: int) -> None:
        i = 0
        while True:
            with lock:
                if len(results) >= total:
                    return
            if stop_at is not None and time.monotonic() >= stop_at:
                return
            r = post(args.url, text, args.timeout, args.mode, args.bearer)
            r["thread"] = wid
            r["idx"] = i
            with lock:
                results.append(r)
            i += 1

    t_start = time.time()
    t_mono = time.monotonic()
    if args.concurrency <= 1:
        worker(0)
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as ex:
            futs = [ex.submit(worker, w) for w in range(args.concurrency)]
            for f in futs:
                f.result()
    wall = time.monotonic() - t_mono

    oks = sorted(r["latency_ms"] for r in results if r["status"] == 200)
    errs = [r for r in results if r["status"] != 200]
    doc = {
        "ok": len(errs) == 0,
        "mode_duration_s": args.duration,
        "duration_s": round(wall, 2),
        "rps_observed": round(len(results) / wall, 2) if wall > 0 else None,
        "n_ok": len(oks),
        "n_err": len(errs),
        "p50_ms": round(percentile(oks, 50), 2) if oks else None,
        "p95_ms": round(percentile(oks, 95), 2) if oks else None,
        "p99_ms": round(percentile(oks, 99), 2) if oks else None,
        "max_ms": round(max(oks), 2) if oks else None,
        "min_ms": round(min(oks), 2) if oks else None,
        "requests": results,  # сырые
        "warmup_first_ms": round(warmup[0]["latency_ms"], 2),
        "meta": requests_meta,
        **read_loadavg(),
        "note": args.note,
        "t_start_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t_start)),
        "t_end_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    with open(args.json_out, "w") as f:
        json.dump(doc, f, ensure_ascii=False, indent=1)
    print(json.dumps({k: v for k, v in doc.items()
                      if k not in ("requests", "meta")}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
