# Сравнение движков

Скрипты, которыми получены цифры в [docs/COMPARISON.md](../../docs/COMPARISON.md).

## Состав

| Файл | Роль |
|---|---|
| `echo_upstream.py` | upstream-заглушка: возвращает тело запроса в base64 |
| `docker-compose.compare.yml` | эхо + guardrails-llm-filter на `127.0.0.1:18080` |
| `compare_engines.py` | прогон нашей матрицы (62 кейса) через их прокси |
| `secrets_check.py` | обратный тест: 8 типовых секретов через оба движка |

## Запуск

```bash
# 1. поднять их прокси с эхо-апстримом
cd tools/compare
docker compose -f docker-compose.compare.yml up -d

# 2. ПДн: наша матрица через их движок
cp ../../presidio/tests/test_matrix.py .
python3 compare_engines.py            # итог: 45/62, детали в compare_result.json

# 3. секреты: их движок и наш анализатор
python3 secrets_check.py --target proxy
docker cp secrets_check.py litellm:/tmp/
docker compose -f ../../docker-compose.yml exec litellm \
  python /tmp/secrets_check.py --target analyzer

# 4. убрать
docker compose -f docker-compose.compare.yml down
```

## Почему base64

Их прокси демаскирует ответы. Если upstream вернёт текст с плейсхолдерами
`<EMAIL_1>` как есть, сервис заменит их обратно на оригиналы, и наблюдать будет
нечего. Base64 убирает плейсхолдеры из ответа, клиент их декодирует сам.

## Оговорки

Матрица написана под наш конвейер (счёт РФ, односложные фамилии, латиница) —
на корпусе из секретов и структурированных идентификаторов счёт будет другим.
Подробно — в [COMPARISON.md](../../docs/COMPARISON.md#честные-оговорки).
