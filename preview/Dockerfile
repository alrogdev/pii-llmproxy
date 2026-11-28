# Образ сервиса «проверки текста» (POST /pii/preview): dry-run без вызова модели.
# База — slim-вариант python: зависимостей всего четыре, тащить весь стек
# Presidio сюда не нужно, большая база только удорожала бы обновления.
FROM python:3.13-slim

WORKDIR /app

# Версии совпадают с контейнером LiteLLM стенда (fastapi/uvicorn/httpx/pyyaml):
# одна и та же логика HTTP/JSON в verify-тестах на живом стенде, и меньше
# неожиданностей при совместной эксплуатации.
RUN pip install --no-cache-dir \
      fastapi==0.136.3 \
      uvicorn==0.51.0 \
      httpx==0.28.1 \
      pyyaml==6.0.3

COPY app.py /app/app.py

# Адреса по умолчанию — compose-сети. Для тестов внутри контейнера litellm
# переопределяются через окружение (см. presidio/tests/test_preview.py).
ENV PII_PREVIEW_CONFIG=/app/config.yaml \
    PII_PREVIEW_LITELLM=http://litellm:4000

EXPOSE 8080
# Один воркер осознанно: нагрузка у endpoint небольшая, а сообщение о
# «сколько найдено» не параллелится конкурентно из-за общего кэша конфига —
# проще один процесс, чем синхронизация.
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080"]
