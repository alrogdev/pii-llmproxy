# pii-llmproxy

Шлюз к внешним LLM с автоматическим обезличиванием персональных данных.
Построен на [LiteLLM](https://github.com/BerriAI/litellm) и штатном
Presidio-guardrail; русская специфика (ИНН, СНИЛС, ОГРН, паспорт, телефоны,
счета, ФИО в косвенных падежах) добавлена распознавателями с контрольными
суммами и дообученной NER-моделью.

[![CI](https://github.com/alrogdev/pii-llmproxy/actions/workflows/ci.yml/badge.svg)](https://github.com/alrogdev/pii-llmproxy/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Версия 1.0.2.** Проверено на LiteLLM v1.108.0 и Presidio 2.2.362, Python 3.12.

```
клиент ──HTTPS──▶ caddy ──▶ litellm ──┬─▶ chat      (без маскировки)
                                      └─▶ chat-pii  (ПДн заменены токенами)
                                             │
                              presidio-analyzer ──▶ находит ПДн
                              presidio-anonymizer ─▶ заменяет на токены
```

---

## Задача

Отправить запрос внешней модели так, чтобы провайдер не увидел персональные
данные, а пользователь получил нормальный ответ:

```
пользователь:  «Повтори: Иванов Пётр Сергеевич, ИНН 7707083893, тел +7 916 123-45-67»
провайдер:     «Повтори: <PERSON_1>, ИНН <INN_RU_1>, тел <PHONE_RF_1>»
пользователь:  «Повтори: Иванов Пётр Сергеевич, ИНН 7707083893, тел +7 916 123-45-67»
```

Полный цикл: **определение → замена → восстановление**, включая стриминг и
`reasoning_content` reasoning-моделей.

---

## Что умеет

| Возможность | Детали |
|---|---|
| 17 типов сущностей | ФИО, адреса, телефоны, email, карты, IP, ИНН, СНИЛС, ОГРН/ОГРНИП, паспорт РФ, расчётный счёт + API_KEY, SECRET_TOKEN, PRIVATE_KEY, DB_DSN (секреты и ключи) + ENCODED_BLOB (base64/hex-блоб с ПДн внутри — маскируется целым блобом) |
| Контрольные суммы | ИНН (10/12), СНИЛС, ОГРН, ОГРНИП, LUHN для карт — не маскируем случайные числа |
| Русский + латиница | ru-NER + дообученная PII-модель + отдельный латинский распознаватель |
| Markdown-таблицы | `|` нормализуется без сдвига смещений, спаны режутся по ячейкам |
| Стриминг и reasoning | токены разворачиваются в потоке и в `reasoning_content` |
| Многошаговые диалоги | маскируется вся история, включая `system` и реплики ассистента |
| Предсказуемые отказы | `fail_open: true/false`, лог `FAIL-OPEN` при утечке без маскировки |
| Тесты | 247 проверок: дымовой 8, распознавание 94, юнит-наборы 31+25+15+35, регрессии 2×11, сквозной путь 8+9 |
| Бенчмарк pii-bench | span-level F1 **90.7** (P 88.6 / R 92.9, микро по 10 маппируемым типам из 13) на `hivetrace/pii-bench` — 1810 незнакомых примеров; методика и просадки в [research/COMPARISON.md](research/COMPARISON.md#независимый-бенчмарк-hivetracepii-bench), прогон — `presidio/tests/benchmark_pii.py` |
| Метрики | `pii_requests_total`, `pii_masked_total`, `pii_fail_open_total`, `pii_unresolved_tokens_total`, `pii_analyze_seconds` на `127.0.0.1:9090/metrics` |
| Проверка текста | `POST /pii/preview` — dry-run без вызова модели: только типы найденного и количество, без значений; см. [docs/CONFIGURATION.md §11](docs/CONFIGURATION.md#11-проверка-текста-post-piipreview) |
| Без утечек в БД | `store_prompts_in_spend_logs: false`, словарь токенов не сохраняется |

---

## Быстрый старт

```bash
git clone https://github.com/<логин>/pii-llmproxy.git /opt/pii-llmproxy
cd /opt/pii-llmproxy

cp .env.example .env && chmod 600 .env        # заполнить секреты
python3 presidio/analyzer/scripts/fetch_ru_pii_model.py   # 640 МБ модели

docker build -t pii-llmproxy-presidio-analyzer:2.2.362-ru1 presidio/analyzer
cp litellm/config.example.yaml litellm/config.yaml        # вписать провайдера

docker compose up -d && docker compose ps
```

Проверка:

```bash
curl -s https://<домен>/v1/models -H "Authorization: Bearer $LITELLM_MASTER_KEY"
tools/verify.sh                                           # 8/8 + 94/94 + 11/11 + 11/11
tools/verify.sh --paid                                    # плюс сквозной путь 8/8
```

Подробно, с проверками на каждом шаге и диагностикой —
**[docs/INSTALL.md](docs/INSTALL.md)**.

---

## Проверка текста

«Попробовать», что маскируется, можно без боевого запроса: сервис `pii-preview`
принимает текст и возвращает только типы найденного и их количество — без значений,
без позиций и без вызова провайдера. Правила поиска те же, что у боевого
guardrail-а: набор сущностей, пороги и лимит длины читаются из того же
`config.yaml`.

```bash
curl -s https://<домен>/pii/preview \
  -H "Authorization: Bearer $LITELLM_KEY" \
  -H "Content-Type: application/json" \
  -d '{"text": "Позвоните Анне на +7 916 123-45-67"}'
# {"found":true,"total":2,"entities":{"PERSON":1,"PHONE_RF":1},"language":"ru","chars":33}
```

Коды ответов: `200` — выполнено (смотрите `found`/`entities`); `400` — тело не
JSON-объект со строкой `text`; `401` — ключ не принят; `413` — текст длиннее
`presidio_analyze_chunk_size_bytes` (превью честно не считает по частям,
разбейте текст); `503` — анализатор или LiteLLM недоступны (fail-closed:
ответить «всё чисто» при аварии значило бы соврать).

Подробнее, включая переменные окружения и почему сервис отдельный —
**[docs/CONFIGURATION.md §11](docs/CONFIGURATION.md#11-проверка-текста-post-piipreview)**.

---

## Структура репозитория

```
docker-compose.yml          стек из 6 сервисов
Caddyfile                   TLS, точка входа, закрытие админки по IP
.env.example                все переменные с пояснениями
litellm/
  config.example.yaml       модели + guardrail (каждый параметр с комментарием)
  guardrails/presidio_failopen.py   fail-open, стриминг, reasoning
preview/
  Dockerfile                образ сервиса «проверки текста»
  app.py                    POST /pii/preview: типы и количество, без значений
presidio/
  analyzer/                 образ анализатора
    Dockerfile              сборка: распознаватели + модели
    analyzer.yaml           конфиг Presidio (язык, сущности, маппинг NER)
    register_ru.py          патч app.py: регистрация + нормализация таблиц
    latin_ner.py            латинские ФИО с гейтами и стоп-листом
    ru_pii_ner.py           ФИО/адреса в косвенных падежах (PII-модель)
    extra_recognizers.py    ИНН/СНИЛС с пробелами, паспорт, городской телефон
    bank_account_gate.py    счёт по структуре (План счетов + ISO-валюта)
    dedupe.py               нарезка по ячейкам таблицы, слияние пересечений
    noise_guard.py          стоп-фильтр случайных строк (PERSON/LOCATION)
    tech_terms.txt          стоп-лист техно-терминов
    ru-rec/                 vendored presidio-ru-recognizers (MIT)
    scripts/fetch_ru_pii_model.py   загрузка PII-модели (пин по коммиту)
  tests/                    9 наборов проверок (212 проверок)
docs/                       документация продукта: установка, настройка, эксплуатация
research/                   аналитика и обзоры: сравнения, бенчмарки, оценки движков
  COMPARISON.md             сравнение с guardrails-llm-filter + бенчмарк pii-bench
  benchmarks/               скрипты, которыми получены цифры сравнения
tools/check_public_safety.py проверка репозитория на утечки
```

Корень репозитория — это продукт: его можно развернуть, не читая `research/`.
В `research/` — только исследования и чужие решения; там нет кода, который попадает
в образ.

---

## Документация

| Документ | О чём |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) | пошаговое развёртывание с проверками и диагностикой |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | каждый параметр, пороги, рецепты, добавление сущностей |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | компоненты, поток запроса, сборка образа, ёмкость |
| [docs/DESIGN.md](docs/DESIGN.md) | почему Presidio, почему fail-open, что отвергли |
| [docs/TESTING.md](docs/TESTING.md) | наборы тестов, ожидаемые результаты, как добавить кейс |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | мониторинг, окна рестарта, масштабирование, бэкап |
| [docs/LIMITATIONS.md](docs/LIMITATIONS.md) | что не покрыто и почему |
| [docs/RISKS.md](docs/RISKS.md) | модель угроз, реестр рисков, действия при утечке |
| [research/](research/README.md) | аналитика: сравнение с guardrails-llm-filter, бенчмарк pii-bench, оценки альтернативных движков |
| [SECURITY.md](SECURITY.md) | сообщения об уязвимостях, чек-лист усиления |

---

## Совместимость

| Компонент | Версия | Почему именно она |
|---|---|---|
| LiteLLM | v1.108.0 | проверены хуки guardrail для стриминга и reasoning |
| Presidio | 2.2.362 | последняя стабильная на Microsoft Container Registry |
| spaCy | 3.8.x (в образе) | `ru_core_news_lg` + `en_core_web_lg` |
| Модель `ru_pii` | `alrosait/spacy_ru_core_news_lg_pii@8e0d9e49` | ФИО/адреса в косвенных падежах |

Версии зафиксированы намеренно: обновление LiteLLM может изменить набор
вызываемых хуков и тихо сломать разворот. Порядок проверки перед обновлением —
в [docs/OPERATIONS.md](docs/OPERATIONS.md#6-обновления).

---

## Ограничения кратко

- изображения и вложения **не** анализируются (для `-pii` модели держите
  `supports_vision: false`);
- один язык NER на запрос: русский — полноценно, латиница — только имена;
- односложная фамилия, совпавшая с техническим термином, не маскируется;
- **секреты и ключи маскируются** в известных форматах: AWS/Stripe/GitHub/Google-
  ключи, Vault-токены, JWT, Basic-авторизация, PEM-блоки, DSN с паролем и
  «ключ: значение» по энтропии — полный список и остаточные риски в
  [docs/LIMITATIONS.md](docs/LIMITATIONS.md#9-секреты-ключи-и-учётные-данные-не-маскируются);
- при `fail_open: true` недоступность Presidio означает запрос без маскировки
  (с записью в лог).

Полный список — [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

---

## Лицензия и сторонний код

Apache-2.0 (см. [LICENSE](LICENSE)). Используются:

| Компонент | Лицензия | Как используется |
|---|---|---|
| LiteLLM | MIT | базовый образ, штатный Presidio-guardrail |
| Microsoft Presidio | MIT | analyzer/anonymizer |
| [presidio-ru-recognizers](https://github.com/brikkoAI/presidio-ru-recognizers) | MIT | вендорено в `presidio/analyzer/ru-rec` |
| spaCy, `ru_core_news_lg`, `en_core_web_lg` | MIT | NER-модели |
| [spacy_ru_core_news_lg_pii](https://huggingface.co/alrosait/spacy_ru_core_news_lg_pii) | Apache-2.0 | дообученная NER-модель (скачивается скриптом) |

Подробности — [NOTICE](NOTICE).
