# Эксплуатация

## 1. Ежедневные проверки

```bash
cd /opt/pii-llmproxy
docker compose ps                                  # все healthy?
docker compose logs --since 24h litellm | grep -c FAIL-OPEN
docker compose logs --since 24h presidio-analyzer | grep -ci error
```

Норма: все `healthy`, `FAIL-OPEN` — 0, ошибок в анализаторе — 0.

## 2. Мониторинг: что и зачем

| Метрика | Источник | Порог | Действие |
|---|---|---|---|
| `pii_fail_open_total` | `curl 127.0.0.1:9090/metrics` (или логи LiteLLM) | > 0 за 15 мин | проверить анализатор; см. §5 |
| `pii_unresolved_tokens_total` | `/metrics` guardrail-а | рост без понятной причины | посмотреть, что модель выдала с токенами; см. docs/LIMITATIONS.md |
| Здоровье анализатора | `docker compose ps` | не `healthy` 5 мин | `docker compose logs presidio-analyzer` |
| Память анализатора | `docker stats` | > 90% лимита | поднять `mem_limit`, разобраться с размером текстов |
| 5xx на `/v1/*` | логи Caddy | > 1% | смотреть LiteLLM |
| Задержка `-pii` | логи LiteLLM (`duration`) | > 2× базовой | проверить длину текстов и очередь |

Алерт на `FAIL-OPEN` обязателен: это единственный сигнал, что ПДн ушли без
маскировки. Простейший вариант — cron/systemd-timer с проверкой логов:

```bash
# /etc/cron.d/pii-failopen
*/5 * * * * root docker logs --since 6m litellm-litellm-1 2>&1 | grep -q FAIL-OPEN && \
  logger -t pii-llmproxy "FAIL-OPEN detected" && \
  curl -fsS -X POST "$ALERT_WEBHOOK" -d 'text=FAIL-OPEN: ПДн ушли без маскировки'
```

### 2.1. Метрики Prometheus guardrail-а

Guardrail экспортирует метрики из процесса LiteLLM на отдельном порту,
`http://127.0.0.1:9090/metrics` (порт задаётся `PII_METRICS_PORT` в compose;
`0` или пустое значение выключает экспорт). Публичный доступ не нужен и
нежелателен: Prometheus скрейпит с хоста или из compose-сети, наружу порт
не публикуется.

```bash
curl -s 127.0.0.1:9090/metrics | grep -E "^pii_"
```

| Метрика | Значение |
|---|---|
| `pii_requests_total{result="masked\|fail_open\|blocked"}` | исходы обработки запроса guardrail-ом. Ветка ответа не считается — это тот же запрос |
| `pii_masked_total{entity}` | вхождения замаскированных токенов по типу сущности (`PERSON`, `PHONE`, `INN_RU`, `SECRET_TOKEN`, …). Объём обезличивания, а не ошибок |
| `pii_unresolved_tokens_total` | токеноподобные остатки в тексте клиента после разворота (модель повредила токен сильнее, чем починила нормализация) |
| `pii_fail_open_total` | запросы, ушедшие провайдеру БЕЗ маскировки. Каждый инкремент — события строки `FAIL-OPEN` в логе |
| `pii_analyze_seconds` | гистограмма длительности маскировки (анализатор + анонимайзер). Верхние корзины расширены до 30 с под длинные документы |
| `pii_detect_total{entity}` | теневой режим (`dry_run: true`): сколько вхождений каждого типа БЫ замаскировано. Обкатка правил (см. docs/CONFIGURATION.md §5.1); в обычном режиме молчит |
| `pii_requests_total{result="detect\|detect_blocked\|detect_fail_open"}` | исходы запроса в теневом режиме: посчитано / был бы отклонён (BLOCK) / анализ не удался. Важно: `pii_fail_open_total` при `dry_run` НЕ растёт (shadow ничего не обещает), алерт FAIL-OPEN остаётся тихим |

Счётчики живут в памяти процесса LiteLLM и сбрасываются при его рестарте —
это нормально: алерты строятся по приросту (`increase`/`rate`), а не по
абсолютным значениям. После рестарта из-за аварии анализатора окно без
маскировки даст сразу заметный прирост `pii_fail_open_total`.

Алерт «ПДн ушли без маскировки» (Prometheus):

```yaml
- alert: PiiFailOpen
  expr: increase(pii_fail_open_total[15m]) > 0
  for: 0m
  labels:
    severity: critical
  annotations:
    summary: "FAIL-OPEN: запросы ушли провайдеру без обезличивания"
    description: "За 15 минут {{ $value }} запросов прошли guardrail без маскировки. Проверить presidio-analyzer по §5."
```

Контроль согласованности: сумма `pii_requests_total` должна соответствовать
количеству запросов в логах Caddy. Нет прироста `pii_requests_total` при
живом трафике — значит, скрейп смотрит не в тот процесс (например, порт
занял другой экспортер), а не в то, что запросов нет; начинать
разбор с `curl 127.0.0.1:9090/metrics | grep pii_`.

## 3. Ёмкость и масштабирование

Замеры на стенде (3–5 активных пользователей):

| Компонент | Память | Лимит в compose |
|---|---|---|
| `presidio-analyzer` | 2.4 ГиБ | 4 ГБ |
| `presidio-anonymizer` | ~45 МБ | 512 МБ |
| `litellm` | 0.8–2 ГиБ | — |
| **Итого** | **~4.5 ГиБ** | сервер от 8 ГБ |

**Воркеры анализатора.** Каждый воркер держит свою копию трёх NER-моделей:
`WORKERS: "1"` → ~2.4 ГиБ, `WORKERS: "2"` → ~5 ГиБ. Для 3–5 пользователей
одного воркера достаточно: анализ короткой реплики — десятки миллисекунд,
очередь возникает только на длинных документах.

Если пользователей станет в разы больше:

1. поднять `WORKERS` до 2 и `mem_limit` до 8 ГБ — самое простое;
2. вынести анализатор на отдельный хост (LiteLLM обращается по URL из
   `presidio_analyzer_api_base`) и включить horizontal scaling;
3. уменьшить `presidio_analyze_chunk_size_bytes` (меньше памяти на вызов,
   больше накладных расходов).

Точка деградации — не CPU, а память: при нехватке OOM-killer убьёт анализатор,
и до его перезапуска (40–60 с) все запросы будут fail-open.

## 4. Рестарт и окна

| Действие | Простой API | Комментарий |
|---|---|---|
| `docker compose up -d --force-recreate litellm` | 20–30 с | применение `config.yaml` |
| `docker compose up -d --force-recreate presidio-analyzer` | 40–60 с | загрузка моделей; до готовности — fail-open |
| `docker compose restart db` | 10–20 с | короче, но LiteLLM переподключится сам |
| Перезагрузка сервера | 60–90 с | анализатор стартует параллельно с LiteLLM |

**Окно без маскировки** — это время, когда LiteLLM уже принимает запросы, а
анализатор ещё не готов. `depends_on` сознательно не выставлен (иначе шлюз не
поднимется минуту после перезагрузки), поэтому:

- плановые работы — в окно низкой нагрузки;
- в логах после каждого рестарта ищите `FAIL-OPEN` и убеждайтесь, что их число
  равно числу запросов за окно (а не больше);
- при жёсткой политике — `fail_open: false`, тогда окно превращается в 500.

## 5. Presidio недоступен: порядок действий

1. `docker compose ps` — статус `presidio-analyzer`.
2. `docker compose logs --tail 100 presidio-analyzer`:
   - `Model ... not found` → потерян `ru_pii` (пересобрать образ);
   - `Worker failed to boot` → чаще всего нехватка памяти или битый конфиг;
   - `Misconfigured engine` → кто-то задал `NLP_CONF_FILE` в окружении.
3. Если анализатор падает по памяти: `docker stats`, проверить, не вырос ли
   `WORKERS`, не пришли ли гигантские тексты.
4. Поднять: `docker compose up -d presidio-analyzer`, дождаться `healthy`.
5. Проверить, что маскировка вернулась: запрос с ФИО → в ответе оригинал, в
   логах нет `FAIL-OPEN`.
6. Разобрать, сколько запросов прошло без маскировки: `grep -c FAIL-OPEN` за
   период недоступности, зафиксировать в инциденте.

## 6. Обновления

| Что обновляем | Риск | Как |
|---|---|---|
| Обновление приложения guardrail (`presidio_failopen.py`, `presidio_metrics.py`) | низкий | правка файла + `--force-recreate litellm`; после — `curl /metrics` показывает счётчики |
| Образ анализатора | средний | новый тег `...-ruN`, `docker compose up -d` |
| Базовый образ Presidio | **высокий** | проверить анкоры `register_ru.py` на новой версии; сборка упадёт, если `app.py` изменился |
| LiteLLM | **высокий** | проверить хуки guardrail: в 1.108.0 unified-путь не вызывает `async_post_call_success_hook` |
| Модели spaCy | средний | пересборка + прогон матрицы (может поехать точность) |

Перед обновлением LiteLLM обязательно прогнать `e2e_matrix.py` на тестовом
стенде: именно смена версии ломает разворот reasoning/стриминга, а не наш код.

## 7. Бэкап

Хранить нужно немного:

```bash
# конфиг и секреты
tar czf backup-$(date +%F).tgz -C /opt pii-llmproxy/litellm/config.yaml \
    pii-llmproxy/.env pii-llmproxy/docker-compose.yml pii-llmproxy/Caddyfile
# БД (ключи, бюджеты, расходы)
docker compose exec -T db pg_dump -U litellm litellm | gzip > db-$(date +%F).sql.gz
```

Образы и `ru_pii` не бэкапятся: восстанавливаются сборкой.

## 8. Ротация секретов

| Секрет | Как менять | Что сломается |
|---|---|---|
| `PROVIDER_API_KEY` | заменить в `.env`, `--force-recreate litellm` | ничего |
| Ключи пользователей | `/key/update` или перевыпуск | клиенты должны обновить ключ |
| `LITELLM_MASTER_KEY` | заменить в `.env`, пересоздать контейнер | интеграции с мастер-ключом |
| `LITELLM_SALT_KEY` | **только вместе с перевыпуском всех ключей**: старые записи расшифровать нельзя | все ключи |
| `POSTGRES_PASSWORD` | `.env` + `ALTER USER` в БД | короткий простой |

## 9. Чего делать нельзя

- включать `store_prompts_in_spend_logs: true` — тексты с ПДн попадут в БД;
- публиковать порты analyzer/anonymizer — сервис принимает исходный текст с ПДн;
- ставить `DEBUG`-логирование guardrail в проде — в логи попадут фрагменты
  текста до маскировки;
- менять `LITELLM_SALT_KEY` «на всякий случай» — потеряете все ключи;
- перезапускать стек, не проверив `FAIL-OPEN` после старта.
