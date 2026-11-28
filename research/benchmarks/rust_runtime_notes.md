# RAM и холодный старт их движка: как снято (L2)

Дата: 2026-11-28. Значения RAM и холодного старта из `research/RUST-PROXY-EVAL.md` §1 и §4
(34–59 МиБ regex / 612–616 МиБ NER, холодный старт до `/healthz` 0.36 с) сняты на стенде
**вручную**, дамп `docker stats --no-stream` и тайминг старта в файл не сохранялись.
Стенд после замера разобран (`docker compose down --volumes`, `docker rmi pii-rust-eval:1.3.0`,
каталог `/opt/rust-eval` удалён), поэтому воспроизводимого артефакта этих трёх чисел в
репозитории нет — ниже точные команды, чтобы их можно было снять заново.

| Что | Значение из отчёта | Как снималось |
|---|---|---|
| RAM regex-конфигурации | 34–59 МиБ | `docker stats --no-stream` в простое, `rust-raw` / `rust-prod`; диапазон — наблюдавшиеся значения в сессии замера (до/после прогона корпуса), одной цифры не сохранилось |
| RAM NER-конфигурации | 612–616 МиБ | то же, `rust-ner` (XLM-R int8, 279 МБ) после прогрева 5 запросов |
| Холодный старт до `/healthz` | 0.36 с | `docker compose up -d rust-raw` и опрос `curl -sf http://127.0.0.1:18190/healthz` до первого ok |
| Наш анализатор (для сравнения) | 2.409 GiB (полный) / 93.64 МиБ (`fast`) | **есть артефакт**: `profiles_deployment.json` (L1, `docker stats --no-stream`, простои, 1 воркер): полный профиль — `ru_core_news_lg` + `latin_ner` + `ru_pii`, `fast` — `ANALYZER_PROFILE=fast` без NLP/NER |

Команды (стенд: `docker-compose.rust-eval.yml`, порты `127.0.0.1:181xx`):

```bash
# RAM: те же форматы строк, что в profiles_deployment.json (L1)
docker stats --no-stream --format '{{.Name}}\t{{.MemUsage}}' \
    rust-raw rust-prod rust-ner rust-ner-prod

# холодный старт до healthz, regex-конфигурация
docker compose -f docker-compose.rust-eval.yml up -d echo rust-raw
start=$(date +%s.%N)
until curl -sf http://127.0.0.1:18190/healthz >/dev/null; do sleep 0.01; done
echo "cold start: $(echo "$(date +%s.%N) - $start" | bc) s"
```

## Независимая перепроверка (ревью L2, методика другая)

При ревью `t_ca3a3e08` числа перемерялись локальным запуском их release-бинаря v1.3.0
(не `docker stats`, а RSS процесса; старт — не контейнера, а самого бинаря):

- RSS: regex 36.8–37.7 МиБ, +NER 711–716 МиБ;
- старт бинаря до готовности слушать: 0.05 с (против 0.36 с «контейнер + healthz» в отчёте —
  разные границы замера, не расхождение).

Эти цифры тоже снимались вручную, JSON-артефакта не сохранилось; сырые результаты ревью
(точность/матрица/латентность) лежали вне репозитория и в него не переносились — в
`research/benchmarks/` уже есть эквиваленты (`rust_pii_result.json`, `rust_matrix_result.json`,
`rust_latency_result.json` и `*_ner_*`).

## Что нужно, чтобы получить артефакт

Поднять стенд по §7 отчёта (`docker-compose.rust-eval.yml`, профиль `ner` для NER-пары),
выполнить команды выше, сложить вывод в `research/benchmarks/rust_docker_stats.txt` и
`rust_coldstart.txt` рядом с этим файлом.
