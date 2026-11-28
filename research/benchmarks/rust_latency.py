#!/usr/bin/env python3
"""L2: латентность llm-proxy-pii-rust на тексте ~2 КБ — методика
latency_profiles.py (L1): прогрев 5 запросов, 100 замеров подряд, p50/p95.

Отличие пути: у нас меряется /analyzePresidio-анализатора; здесь — полный
round-trip их прокси (маскирование запроса → эхо-апстрим → разворот ответа),
то есть доля не только детекции, но и HTTP-хопов и разворота. Два текста:
типовой с ПДн (тот же, что в latency_profiles.py, 1878 знаков) и такого же
объёма без ПДн — разница показывает стоимость детекции. Плюс эхо напрямую
(без прокси) — чтобы вычесть сетевой хоп.

Запуск на хосте стенда:
  python3 rust_latency.py --proxy http://127.0.0.1:18191 --echo http://127.0.0.1:18193
"""
from __future__ import annotations

import argparse
import json
import time
import urllib.request

N = 100
TEXT = (
    "Клиент: Иванов Пётр Сергеевич, паспорт 4505 678901, ИНН 7707083893, "
    "СНИЛС 112-233-445 95, телефон +7 (495) 500-55-50, почта ivanov@example.com, "
    "карта 4111 1111 1111 1111, счёт 40702810100000000001, ОГРН 1027700132195, "
    "ОГРНИП 304500116000157, адрес: г. Москва, ул. Тверская, д. 1. "
    "Дополнительный текст для объёма. "
) * 6
# 1878 знаков без ПДн: тот же объём, только наполнитель
NOPII = ("Заявка в техническую поддержку отправлена и зарегистрирована в системе. "
         "Ответ придёт на корпоративный портал в течение рабочего дня. "
         "Приоритет: обычный. Исполнитель назначен автоматически. ") * 13


def post(url, text):
    body = json.dumps({"model": "echo",
                       "messages": [{"role": "user", "content": text}]}).encode()
    req = urllib.request.Request(
        f"{url}/v1/chat/completions", data=body,
        headers={"Content-Type": "application/json"})
    t0 = time.monotonic()
    with urllib.request.urlopen(req, timeout=120) as r:
        json.loads(r.read().decode())
    return time.monotonic() - t0


def percentile(sorted_values, q):
    idx = min(len(sorted_values) - 1,
              int(round(q / 100.0 * (len(sorted_values) - 1))))
    return sorted_values[idx]


def bench(targets, text, warmup=5, n=N):
    values = []
    url = targets[0]
    for _ in range(warmup):
        post(url, text)
    for _ in range(n):
        values.append(post(url, text) * 1000)
    values.sort()
    return {
        "p50_ms": percentile(values, 50), "p95_ms": percentile(values, 95),
        "mean_ms": sum(values) / len(values), "min_ms": values[0],
        "n": len(values), "chars": len(text),
    }


def bench_unique(url, n=N):
    """100 запросов уникальными текстами: content-keyed кэш детекции
    (src/pii/cache.rs, ключ = точные байты поля) всегда промахивается — это
    честная «стоимость детекции», которую скрывает прогон одним тем же
    текстом. Уникальность не меняет ПДн-содержимое: солится только
    служебная метка в конце."""
    values = []
    for i in range(5):  # прогрев
        post(url, f"{TEXT}\nслужебная метка warmup-{i}", )
    for i in range(n):
        values.append(post(url, f"{TEXT}\nслужебная метка заявки {i:04d}-У") * 1000)
    values.sort()
    return {
        "p50_ms": percentile(values, 50), "p95_ms": percentile(values, 95),
        "mean_ms": sum(values) / len(values), "min_ms": values[0],
        "n": len(values),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default="http://127.0.0.1:18191")
    ap.add_argument("--echo", default="http://127.0.0.1:18193")
    ap.add_argument("--out", default="rust_latency_result.json")
    args = ap.parse_args()

    result = {"chars_pii": len(TEXT), "chars_nopii": len(NOPII), "configs": {}}
    result["configs"]["proxy_pii"] = bench([args.proxy], TEXT)
    result["configs"]["proxy_nopii"] = bench([args.proxy], NOPII)
    result["configs"]["proxy_pii_unique"] = bench_unique(args.proxy, N)
    result["configs"]["echo_only_pii"] = bench([args.echo], TEXT)

    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=1)
    for name, st in result["configs"].items():
        print(f"{name}: p50 {st['p50_ms']:.1f} мс / p95 {st['p95_ms']:.1f} мс "
              f"(n={st['n']})")


if __name__ == "__main__":
    main()
