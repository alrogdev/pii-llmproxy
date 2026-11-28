# Установка и развёртывание

Пошаговая инструкция: от чистого сервера до работающего шлюза с обезличиванием
ПДн. Каждый шаг заканчивается проверкой — если проверка не прошла, дальше идти
нет смысла.

Ориентировочное время: 30–40 минут, из них ~10 минут — сборка образа анализатора.

---

## 0. Что получится в итоге

Четыре контейнера в одной compose-сети:

```
клиент ──HTTPS──▶ caddy ──▶ litellm ──┬─▶ провайдер модели (chat)
                                      │
                                      └─▶ провайдер модели (chat-pii)
                                             ▲
                                             │  токены <PERSON_1> вместо ПДн
                                             │
                          litellm ──HTTP──▶ presidio-analyzer
                                 └──HTTP──▶ presidio-anonymizer
```

- `chat` — обычная модель без обезличивания;
- `chat-pii` — та же модель, но вход маскируется Presidio, ответ разворачивается;
- наружу открыт только Caddy (80/443); Presidio и LiteLLM доступны только внутри
  compose-сети.

---

## 1. Требования

| Что | Минимум | Комфортно | Комментарий |
|---|---|---|---|
| CPU | 2 ядра | 4 ядра | NER на CPU, один воркер анализатора |
| RAM | 6 ГБ | 8–10 ГБ | анализатор ~2.4 ГиБ, LiteLLM ~0.8–2 ГиБ, БД/прочее ~0.5 ГиБ |
| Диск | 10 ГБ | 20 ГБ | образы ~5 ГБ + 640 МБ модели + БД |
| ОС | Ubuntu 22.04/24.04, Debian 12 | — | подойдёт любой Linux с Docker |
| Docker | 24+ | 27+ | нужен compose-плагин v2 (`docker compose`, не `docker-compose`) |
| Домен | обязателен для TLS | — | A-запись на IP сервера |
| Внешняя сеть | исходящая | — | нужна на этапе сборки (модели spaCy) и для вызовов провайдера |

Проверка версий:

```bash
docker --version           # Docker version 27.x
docker compose version     # Docker Compose version v2.x
free -g | head -2          # Mem: >= 6
df -h /                    # Avail: >= 10G
```

### 1.1 Что откуда скачивается

| Компонент | Источник | Размер | Когда |
|---|---|---|---|
| LiteLLM | `ghcr.io/berriai/litellm:v1.108.0` | ~1.4 ГБ | `docker compose up` |
| Presidio analyzer (база) | `mcr.microsoft.com/presidio-analyzer:2.2.362` | ~2.8 ГБ | `docker build` |
| Presidio anonymizer | `mcr.microsoft.com/presidio-anonymizer:2.2.362` | ~250 МБ | `docker compose up` |
| Postgres | `postgres:16-alpine` | ~240 МБ | `docker compose up` |
| Caddy | `caddy:2-alpine` | ~25 МБ | `docker compose up` |
| `ru_core_news_lg` | внутри `docker build` (spaCy models) | ~500 МБ | `docker build` |
| `en_core_web_lg` | уже в базовом образе Presidio | — | — |
| `ru_pii` (ФИО/адреса) | Hugging Face, пин по коммиту | ~640 МБ | шаг 5, **до** сборки |
| `presidio-ru-recognizers` | в репозитории (`presidio/analyzer/ru-rec`) | ~40 КБ | — |

Все образы — публичные, регистрация и токены не нужны. Модели скачиваются
один раз; дальше стек работает без внешней сети (кроме вызовов провайдера).

Итого на диске: ~6 ГБ образов + 640 МБ модели + БД.

---

## 2. Подготовка сервера

```bash
# 2.1 Обновление и базовые пакеты
sudo apt update && sudo apt -y upgrade
sudo apt -y install ca-certificates curl git ufw

# 2.2 Docker (если ещё нет)
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER"   # перелогиньтесь после этого

# 2.3 Файрвол: наружу только 22/80/443
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw --force enable
sudo ufw status

# 2.4 Синхронизация времени (влияет на TLS-сертификаты)
sudo timedatectl set-timezone UTC
```

**Проверка:** `docker run --rm hello-world` завершается успешно.

---

## 3. Код и каталоги

```bash
sudo mkdir -p /opt/pii-llmproxy && sudo chown "$USER" /opt/pii-llmproxy
git clone https://github.com/<ВАШ_ЛОГИН>/pii-llmproxy.git /opt/pii-llmproxy
cd /opt/pii-llmproxy
```

Структура, с которой вы будете работать:

```
docker-compose.yml          # стек
.env                        # ваши секреты (создадите на шаге 4)
Caddyfile                   # TLS и точка входа
litellm/
  config.yaml               # ← из config.example.yaml, ваши модели и guardrail
  guardrails/presidio_failopen.py   # кастомный guardrail (менять не нужно)
presidio/
  analyzer/                 # образ анализатора: NER, паттерны, патч app.py
  tests/                    # скрипты проверки (см. docs/TESTING.md)
docs/                       # документация
```

---

## 4. Переменные окружения

```bash
cp .env.example .env
chmod 600 .env
```

Сгенерируйте секреты и впишите в `.env`:

```bash
openssl rand -hex 24     # LITELLM_MASTER_KEY
openssl rand -hex 24     # LITELLM_SALT_KEY   (после первого старта не менять!)
openssl rand -base64 18  # POSTGRES_PASSWORD
openssl rand -base64 18  # UI_PASSWORD
```

| Переменная | Зачем | Пример |
|---|---|---|
| `LITELLM_DOMAIN` | домен для TLS | `llm-gateway.example.com` |
| `LITELLM_MASTER_KEY` | мастер-ключ API/админки | `sk-...` (48 hex) |
| `LITELLM_SALT_KEY` | шифрование секретов в БД | `sk-...` |
| `UI_USERNAME`, `UI_PASSWORD` | вход в веб-панель | `admin`, сложный пароль |
| `POSTGRES_PASSWORD` | пароль БД | случайный |
| `PROVIDER_API_KEY` | ключ вашего LLM-провайдера | `sk-...` |
| `PROXY_BASE_URL` | публичный URL шлюза | `https://llm-gateway.example.com` |

**Проверка:** `grep -c '=' .env` — не меньше 7 строк; `ls -l .env` — права `600`.

> Секреты живут только в `.env`. В `litellm/config.yaml` ключи подставляются как
> `os.environ/PROVIDER_API_KEY` — так они не попадают в репозиторий и в логи.

---

## 5. Модель ФИО/адресов (640 МБ)

Модель `alrosait/spacy_ru_core_news_lg_pii` вендорится в контекст сборки — иначе
`docker build` рвётся на скачивании с huggingface.co.

```bash
python3 -m venv /tmp/hf && /tmp/hf/bin/pip -q install 'huggingface_hub==0.26.2'
/tmp/hf/bin/python presidio/analyzer/scripts/fetch_ru_pii_model.py
```

Ожидаемый вывод:

```
Скачиваю alrosait/spacy_ru_core_news_lg_pii@8e0d9e49 -> .../presidio/analyzer/ru_pii
Готово: ~640 МБ
Проверка загрузки: [('Иванов Пётр Сергеевич', 'NAME')]
```

**Проверка:** `du -sh presidio/analyzer/ru_pii` ≈ 640 МБ; каталог в `.gitignore`.

Офлайн-вариант: скопируйте каталог `ru_pii` с машины, где он уже есть. Если
модели нет совсем — см. шапку скрипта: анализатор соберётся без неё, но адреса
будут распознаваться хуже.

---

## 6. Сборка образа анализатора

```bash
cd /opt/pii-llmproxy
docker build -t pii-llmproxy-presidio-analyzer:2.2.362-ru1 presidio/analyzer
```

Что происходит внутри (полезно понимать при отладке):

1. База `mcr.microsoft.com/presidio-analyzer:2.2.362`.
2. Копируются русские распознаватели `presidio-ru-recognizers` (ИНН/СНИЛС/ОГРН/
   ОГРНИП/паспорт/телефон/р-с с проверкой контрольных сумм).
3. Копируются наши модули: латинский NER, паттерны с пробелами, PII-модель,
   структурная проверка счёта, нормализация спанов.
4. `install_nlp_models.py --conf_file ru_nlp.yaml` — скачивает `ru_core_news_lg`
   (в базовом образе уже есть `en_core_web_lg`, она нужна для латиницы).
5. Копируется вендоренная PII-модель и проверяется, что она грузится.
6. `register_ru.py` патчит `/app/app.py`: регистрирует распознаватели и
   нормализацию `|`. Если анкор не найден — сборка падает (защита от тихой
   сборки без распознавателей).

**Проверка:**

```bash
docker run --rm --entrypoint python pii-llmproxy-presidio-analyzer:2.2.362-ru1 -c "
import spacy
print('модели:', spacy.util.get_installed_models())"
# ожидается список, включающий ru_core_news_lg и en_core_web_lg
```

---

## 6.1 Что именно патчится и почему

Наша логика живёт в двух местах: **модули** (новые файлы, ничего не ломают) и
**патч `app.py`** штатного образа Presidio (три вставки по анкорам). Патч делает
`register_ru.py` на этапе сборки.

| # | Анкор в `/app/app.py` | Что вставляется | Зачем |
|---|---|---|---|
| 1 | `self.batch_engine = BatchAnalyzerEngine(self.engine)` | регистрация распознавателей РФ + латиницы + PII-модели, отключение «мягкого» `BankAccountRfRecognizer` | реестр Presidio умеет только предопределённые и YAML-паттерны; произвольные классы — только кодом |
| 2 | `batch = req_data.text if batch_request else [req_data.text]` | замена `\|` на пробел с сохранением длины | NER рвётся на markdown-таблицах; длина сохраняется, поэтому смещения остаются валидными для оригинала |
| 3 | `for recognizer_result_list in iterator: ... results.append(...)` | `clamp_to_cells` + `dedupe_overlaps` | спаны, вылезшие за ячейку таблицы, режутся по ячейкам; пересечения объединяются |

Свойства патча:

- **идемпотентность** — повторный запуск ничего не дублирует (проверка по
  маркерам `LatinSpacyRecognizer()`, `t.replace('|', ' ')`, `dedupe_overlaps`);
- **громкий отказ** — если анкор найден не ровно один раз, сборка падает:
  `ERROR: anchor found N times in /app/app.py; presidio app.py changed`. Это
  защита от тихой сборки без распознавателей при обновлении базового образа;
- **без правок в рантайме** — патч применяется к файлу в образе, поэтому
  пересоздание контейнера его не снимает.

Проверить, что патч применился:

```bash
docker compose exec presidio-analyzer python -c "
src = open('/app/app.py', encoding='utf-8').read()
print('регистрация:', 'get_extra_recognizers' in src)
print('нормализация таблиц:', chr(116)+chr(46)+'replace' in src)
print('dedupe:', 'dedupe_overlaps' in src)"
```

Все три строки должны быть `True`. В логах сборки при этом видно `patched /app/app.py`.

### Если базовый образ обновился и анкор не найден

```bash
# найти актуальное место вставки в новом образе
docker run --rm --entrypoint sh mcr.microsoft.com/presidio-analyzer:<новая-версия> -c \
  "grep -n 'BatchAnalyzerEngine(self.engine)' /app/app.py; \
   grep -n 'req_data.text if batch_request' /app/app.py; \
   grep -n 'results.append(recognizer_result_list)' /app/app.py"
```

Обновите константы `ANCHOR`, `NORMALIZE_ANCHOR`, `DEDUPE_ANCHOR` в
`presidio/analyzer/register_ru.py` под новые строки и пересоберите образ.
Семантика вставок не меняется — меняются только «крючки».

### LiteLLM не патчится

Guardrail — отдельный файл, который монтируется в контейнер и подключается
строкой `guardrail: "guardrails.presidio_failopen.FailOpenPresidioPII"`. Образ
LiteLLM остаётся штатным: обновление = смена тега, без пересборки. Именно
поэтому мы не форкали `litellm/proxy/guardrails/guardrail_hooks/presidio.py`.

## 7. Конфигурация LiteLLM

```bash
cp litellm/config.example.yaml litellm/config.yaml
```

Откройте `litellm/config.yaml` и замените:

| Что | На что заменить |
|---|---|
| `openai/provider-model` | имя модели у вашего провайдера |
| `https://llm-provider.example.com/v1` | ваш OpenAI-совместимый endpoint |
| `input_cost_per_token` / `output_cost_per_token` | реальные тарифы |
| `max_input_tokens` / `max_output_tokens` | лимиты модели |
| `supports_vision` | `true`, только если готовы принять риск ПДн в картинках |

Остальное (guardrail, пороги, сущности) можно оставить как есть — это проверенная
конфигурация. Подробный разбор каждого параметра: [CONFIGURATION.md](CONFIGURATION.md).

**Проверка синтаксиса:**

```bash
docker run --rm -v "$PWD/litellm/config.yaml:/c.yaml:ro" python:3.12-slim \
  python -c "import yaml,sys; yaml.safe_load(open('/c.yaml')); print('YAML OK')"
```

---

## 8. Запуск стека

```bash
cd /opt/pii-llmproxy
docker compose up -d
docker compose ps
```

Порядок старта и что ждать:

| Сервис | Первый старт | Как понять, что готов |
|---|---|---|
| `db` | 5 с | `healthy` |
| `presidio-analyzer` | ~6–8 с до готовности* | `healthy` (грузит три NER-модели) |
| `presidio-anonymizer` | 10 с | `healthy` |
| `litellm` | 15–30 с | `healthy` |
| `caddy` | 5 с | получает сертификат, в логах `certificate obtained successfully` |

\* *Первый старт после долгого простоя дольше (холодный page cache). Цифры —
замер 28.11.2026, образы ru11/ru12: gunicorn открывает порт 3000 через ~1 с
после старта контейнера, NLP-модели прогружены и движок отвечает через ~6 с
(`docker logs --timestamps presidio-analyzer | head -20`); при рестарте
готовность ~7,5–8,2 с (`tools/measure_failopen_window.py`, см.
[OPERATIONS.md](OPERATIONS.md) §4). Окно деградации — не долгая загрузка
моделей, а порт, открытый раньше готовности: запрос, пришедший между ~1 с
и готовностью, получает 500 → fail-open. Закрывается прогревом, ретраем и
`wait_for_analyzer` (тот же §4).*

```bash
docker compose ps --format 'table {{.Name}}\t{{.Status}}'
docker compose logs -n 30 litellm
docker compose logs -n 30 presidio-analyzer
```

**Проверка готовности шлюза:**

```bash
curl -s http://127.0.0.1:4000/health/readiness   # изнутри: docker compose exec litellm ...
# {"status":"healthy","db":"connected"}
```

Если `presidio-analyzer` циклически перезапускается — смотрите
`docker compose logs presidio-analyzer`: почти всегда это либо не скачалась
PII-модель (шаг 5), либо изменился `app.py` в новой версии базового образа
(тогда сборка падает на `register_ru.py`, а не в рантайме).

---

## 9. Первичная настройка доступа

### 9.1 Проверить, что модели видны

```bash
export LITELLM_MASTER_KEY="$(grep '^LITELLM_MASTER_KEY=' .env | cut -d= -f2-)"
curl -s -H "Authorization: Bearer $LITELLM_MASTER_KEY" \
  https://llm-gateway.example.com/v1/models | python3 -m json.tool | head -30
```

Должны быть `chat` и `chat-pii`.

### 9.2 Выдать ключ пользователю

```bash
curl -s -X POST https://llm-gateway.example.com/key/generate \
  -H "Authorization: Bearer $LITELLM_MASTER_KEY" \
  -H 'Content-Type: application/json' \
  -d '{
        "key_alias": "ivanov",
        "models": ["chat", "chat-pii"],
        "max_budget": 500,
        "budget_duration": "30d"
      }' | python3 -m json.tool
```

В ответе будет `key` (начинается с `sk-`) — это ключ для клиента. Ключ
показывается один раз, сохраните его в менеджере секретов.

Добавить модель в уже выданный ключ (без перевыпуска) можно в БД:

```sql
UPDATE "LiteLLM_VerificationToken"
   SET models = array_append(models, 'chat-pii')
 WHERE key_alias = 'ivanov' AND NOT ('chat-pii' = ANY(models));
```

### 9.3 Проверить, что ключ работает

```bash
export USER_KEY=sk-...   # из шага 9.2
curl -s https://llm-gateway.example.com/v1/chat/completions \
  -H "Authorization: Bearer $USER_KEY" -H 'Content-Type: application/json' \
  -d '{"model":"chat-pii","messages":[{"role":"user","content":"Ответь одним словом: работает?"}],"max_tokens":64}'
```

---

## 10. Проверка обезличивания (обязательно)

### 10.1 Маскировка и разворот

```bash
curl -s https://llm-gateway.example.com/v1/chat/completions \
  -H "Authorization: Bearer $USER_KEY" -H 'Content-Type: application/json' \
  -d '{"model":"chat-pii","max_tokens":600,"temperature":0,
       "messages":[{"role":"user","content":"Повтори дословно: Иванов Пётр Сергеевич, ИНН 7707083893, тел +7 916 123-45-67."}]}' \
  | python3 -c "import json,sys; print(json.load(sys.stdin)['choices'][0]['message']['content'])"
```

Ожидается: в ответе **оригиналы** (ФИО, ИНН, телефон), а не `<PERSON_1>`.

### 10.2 Что модель видела только токены

Попросите модель пересказать, что она получила:

```bash
... "content":"Перечисли дословно всё, что ты видишь в моём сообщении: Иванов Пётр, тел +7 916 123-45-67."
```

Если в ответе фигурируют `<PERSON_1>`/`<PHONE_RF_1>` — маскировка работает
(клиенту они вернутся уже развёрнутыми, поэтому смотрите именно «сырой» смысл
ответа, например через reasoning-поле).

### 10.3 Автоматические проверки

```bash
# дымовой тест: сервисы живы + цикл маскировки работает (8 проверок, 3 вызова модели)
docker compose cp presidio/tests/smoke.py litellm:/tmp/
docker compose exec litellm python /tmp/smoke.py           # ожидается 8/8

# матрица распознавания: 94 кейса (вкл. секреты и закодированные блобы), бесплатно
docker compose cp presidio/tests/test_matrix.py litellm:/tmp/
docker compose exec litellm python /tmp/test_matrix.py     # ожидается 94/94
```

Полный набор и трактовка результатов: [TESTING.md](TESTING.md).

---

## 11. Обновление и откат

Обновление кода/образа:

```bash
cd /opt/pii-llmproxy
git pull
docker build -t pii-llmproxy-presidio-analyzer:2.2.362-ru2 presidio/analyzer
# в docker-compose.yml заменить тег образа и/или версию LiteLLM
docker compose up -d
```

Откат:

```bash
# вернуть предыдущий тег образа в docker-compose.yml
docker compose up -d --force-recreate presidio-analyzer
```

> **Важно:** правка `litellm/config.yaml` применяется только пересозданием
> контейнера: `docker compose up -d --force-recreate litellm`. Команда
> `up -d` без изменений в `docker-compose.yml` контейнер не пересоздаёт, и
> старый конфиг продолжает работать. Симптом: «поменял настройку — ничего не
> изменилось».

---

## 12. Диагностика

| Симптом | Причина | Что делать |
|---|---|---|
| `presidio-analyzer` перезапускается, в логах `Worker failed to boot` | не загрузилась модель или PII-модели нет в контексте | шаг 5, затем пересобрать образ |
| В логах анализатора `Misconfigured engine, supported languages ...` | переопределены `NLP_CONF_FILE`/`RECOGNIZER_REGISTRY_CONF_FILE` | не задавайте их в compose: конфиг целиком в `analyzer.yaml` |
| `405 /v1/...` или пустой список моделей | нет модели в `model_list` или ключ без прав | `/v1/models` мастер-ключом, проверить `models` у ключа |
| В ответе видны `<PERSON_1>` | не сработал разворот: `output_parse_pii` выключен, или токен «выдуман» моделью | проверить `output_parse_pii: true`; выдуманные токены не разворачиваются by design |
| `FAIL-OPEN` в логах LiteLLM | Presidio недоступен/медленный, запрос ушёл без маскировки | `docker compose ps`, логи анализатора; см. OPERATIONS.md |
| HTTP 500 `set_supportive_context_word` | кастомный распознаватель вернул результат без `analysis_explanation` | в наших модулях это учтено; ошибка означает чужой/самописный recognizer |
| Caddy не получает сертификат | домен не указывает на сервер / закрыт 80 порт | `dig +short $LITELLM_DOMAIN`, `ufw status` |

Логи:

```bash
docker compose logs -f litellm
docker compose logs -f presidio-analyzer
docker compose exec litellm tail -n 50 /app/../logs/* 2>/dev/null || true
```

---

## 13. Чек-лист приёмки

- [ ] `docker compose ps` — все сервисы `healthy`
- [ ] `/v1/models` отдаёт `chat` и `chat-pii`
- [ ] запрос к `chat-pii` с ПДн возвращает оригиналы, токенов в ответе нет
- [ ] `test_matrix.py` — 94/94
- [ ] `e2e_matrix.py` — 8/8 (платные вызовы)
- [ ] `docker compose logs litellm | grep -c FAIL-OPEN` — 0
- [ ] в `LiteLLM_SpendLogs` поля `messages`/`response` пустые (`{}`)
- [ ] порты Presidio не опубликованы: `docker compose ps` показывает только 80/443 у caddy
- [ ] `.env` с правами 600, в git не попал (`git check-ignore .env`)
- [ ] веб-панель закрыта по IP (или отключена) — см. `Caddyfile`

Дальше: [CONFIGURATION.md](CONFIGURATION.md) — тонкая настройка сущностей,
порогов и моделей; [OPERATIONS.md](OPERATIONS.md) — эксплуатация и ёмкость.
