"""POST /pii/preview — «попробовать обезличивание» без боевого запроса.

Зачем это вообще: у пользователей нет безопасного способа «попробовать»,
как guardrail отработает их текст — любое испытание упирается в боевой
вызов модели (расход денег и след в истории диалога).
Endpoint принимает текст и возвращает ТОЛЬКО типы найденного и количество:
без значений, без позиций и без вызова провайдера.

Почему отдельный сервис, а не маршрут LiteLLM: у LiteLLM v1.108 нет
конфигурируемой точки объявления кастомных HTTP-маршрутов — единственное
место расширения на боевой трафик это guardrail-хуки, которые живут внутри
запроса к модели. Отдельный маленький сервис позволяет опубликовать endpoint
рядом с боевым шлюзом, не трогая сам LiteLLM (ноль риска для боевой
маскировки), и наружу открывается по тем же правилам, что и он: через
Caddy по HTTPS.

Почему авторизация делегируется LiteLLM: ключи (мастера и виртуальные)
существуют только у LiteLLM — мастер-ключ живёт в его окружении, виртуальные
в его БД. Дублировать их сюда запрещено тем более, что здесь это была бы
вторая копия секрета. Поэтому сервис переспрашивает LiteLLM его же
GET /v1/models с присланным заголовком Authorization: живой ключ получает
200, мёртвый — 401. Проверено на стенде: /key/info для этой роли НЕ годится —
мастер-ключ не хранится в БД и там даёт 404.

Почему ответ только агрегатами: endpoint доступен любому живому ключу
LiteLLM, то есть аудитория шире, чем у боевых моделей. Формат ответа
(found/total/entities/{тип: счёт}) собирается из подсчётов, значения и
смещения спанов никогда не выходят из этого процесса. Сюда же — почему
в лог не пишется тело запроса: напечатать «сколько и каких типов» можно,
текст нельзя (в логах он попадёт на диск, а владелец логов — не только
отправитель текста).

Почему та же логика поиска, что у боевого пути: смысл превью — показать,
что замаскировалось бы. Поэтому запрос уходит в тот же /analyze с тем же
набором сущностей и фильтруется теми же порогами уверенности; всё это
читается из смонтированного config.yaml LiteLLM при каждом запросе
(по mtime), чтобы превью не разошлось с конфигом, который правят прямо
на стенде. Если разбирать конфиг на старте — после правки на стенде
превью молча начало бы врать.

Почему fail-closed, когда боевой путь fail-open: превью ничего не создаёт
и от провайдера не зависит, его единственная ценность — достоверность.
Ответить 503 при недоступности анализатора честно; ответить «всё чисто» —
ложь, обесценивающая сам сервис. У боевого пути цены обратные:
там недоступность анализатора блокирует переписку, поэтому он сознательно
fail-open (см. presidio_failopen.py).
"""

from __future__ import annotations

import asyncio
import os
import time
import weakref
from collections import Counter
from typing import Any

import httpx
import yaml
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

# Пути и адреса — через окружение: в контейнере LiteLLM (где гоняются тесты)
# шлюз доступен на 127.0.0.1, а в compose-сети — по имени сервиса.
CONFIG_PATH = os.environ.get("PII_PREVIEW_CONFIG", "/app/config.yaml")
LITELLM_BASE = os.environ.get("PII_PREVIEW_LITELLM", "http://litellm:4000").rstrip("/")
GUARDRAIL_NAME = os.environ.get("PII_PREVIEW_GUARDRAIL", "pii-mask")
# Таймаут проверки ключа меньше боевого: проверка — локальный запрос к БД
# LiteLLM, долгий ответ означает аварию, а не «подумать».
AUTH_TIMEOUT = httpx.Timeout(5.0)

# Клиенты httpx привязаны к event loop, на котором созданы: под uvicorn он
# один и пул соединений переиспользуется, но в тестах (fastapi TestClient)
# цикл свой на каждый запрос — иначе получаем «Event loop is closed». Поэтому
# клиент кэшируется по loop-у: и в бою пул живёт, и тесты работают.
_http_clients: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop,
                                         httpx.AsyncClient] = weakref.WeakKeyDictionary()


def _http() -> httpx.AsyncClient:
    """Клиент httpx для текущего event loop-а (создаётся лениво, один на loop)."""
    loop = asyncio.get_running_loop()
    client = _http_clients.get(loop)
    if client is None:
        client = httpx.AsyncClient()
        _http_clients[loop] = client
    return client

app = FastAPI(
    title="pii-preview",
    # Swagger-схему наружу не отдаём: endpoint один, его проще описать
    # документацией, чем держать живую схему да ещё и публично.
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


class PreviewConfigError(Exception):
    """config.yaml не описывает guardrail превью — сервис не может работать."""


def _parse_guardrail(doc: Any) -> dict[str, Any]:
    """Достать настройки боевого guardrail-а из разобранного config.yaml.

    Читаем строго то, что определяет «что замаскировалось бы»: набор
    сущностей, пороги, язык, адрес анализатора и лимит размера — те же
    поля, из которых LiteLLM формирует запрос к /analyze и фильтрует
    результаты (filter_analyze_results_by_score у штатного presidio-хука).
    """
    for guardrail in doc.get("guardrails") or []:
        if guardrail.get("guardrail_name") != GUARDRAIL_NAME:
            continue
        params = guardrail.get("litellm_params") or {}
        analyzer_base = (params.get("presidio_analyzer_api_base")
                         or "http://presidio-analyzer:3000").rstrip("/")
        return {
            "entities": list((params.get("pii_entities_config") or {}).keys()),
            "language": params.get("presidio_language") or "en",
            "analyzer": analyzer_base,
            # Пороги — копия семантики боевого пути: порог по типу сильнее
            # глобального ALL, отсутствие обоих = не фильтруем.
            "thresholds": dict(params.get("presidio_score_thresholds") or {}),
            "chunk": int(params.get("presidio_analyze_chunk_size_bytes") or 0) or 65536,
            "timeout": float(params.get("timeout") or 30),
        }
    raise PreviewConfigError(
        f"в {CONFIG_PATH} нет guardrail '{GUARDRAIL_NAME}' — превью нечего показывать"
    )


# Кэш настроек: {"mtime": float, "cfg": dict}. Читаем конфиг не чаще,
# чем он меняется: stat дёшев, а parse yaml на каждый запрос — лишняя работа.
_config_cache: dict[str, Any] = {}


def guardrail_settings() -> dict[str, Any]:
    """Настройки боевого guardrail-а; перечитываются при изменении config.yaml."""
    try:
        mtime = os.stat(CONFIG_PATH).st_mtime
    except OSError as exc:
        raise HTTPException(
            status_code=503,
            detail=f"конфиг недоступен ({exc.strerror or CONFIG_PATH})",
        ) from exc
    if _config_cache.get("mtime") != mtime:
        try:
            with open(CONFIG_PATH, encoding="utf-8") as handle:
                doc = yaml.safe_load(handle)
        except (OSError, yaml.YAMLError) as exc:
            # Сломанный конфиг — состояние LiteLLM, а не превью; тут честно
            # отказать и не гадать прежними настройками.
            raise HTTPException(status_code=503, detail="config.yaml не разбирается") from exc
        try:
            cfg = _parse_guardrail(doc)
        except PreviewConfigError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        _config_cache["mtime"] = mtime
        _config_cache["cfg"] = cfg
    return _config_cache["cfg"]


async def require_valid_key(request: Request) -> None:
    """Проверка ключа LiteLLM; dependency для /pii/preview.

    Fail-closed во всех авариях: если ключ проверить не удалось (LiteLLM
    недоступен), лучше 503, чем анонимный доступ. /health без ключа —
    это живость compose-healthcheck-а, он не отдаёт данных.
    """
    auth = request.headers.get("authorization")
    if not auth:
        raise HTTPException(
            status_code=401,
            detail="нужен ключ LiteLLM: заголовок Authorization: Bearer <ключ>",
        )
    try:
        response = await _http().get(
            f"{LITELLM_BASE}/v1/models",
            headers={"Authorization": auth},
            timeout=AUTH_TIMEOUT,
        )
    except httpx.RequestError:
        raise HTTPException(
            status_code=503,
            detail="LiteLLM недоступен, ключ проверить нельзя — отказ может быть ложным",
        ) from None
    if response.status_code in (401, 403):
        raise HTTPException(status_code=401, detail="ключ не принят LiteLLM")
    if response.status_code != 200:
        # 5xx LiteLLM — тоже fail-closed: неверно трактовать аварию как отказ.
        raise HTTPException(
            status_code=503,
            detail=f"проверка ключа не удалась (LiteLLM вернул {response.status_code})",
        )


def apply_threshold_filter(results: list[dict[str, Any]],
                           thresholds: dict[str, float]) -> list[dict[str, Any]]:
    """Те же правила, что filter_analyze_results_by_score у боевого пути.

    Порог берётся по типу, иначе глобальный ALL; результата без порога ниже
    него выбрасываются. Дублируем вместо импорта: это две строки логики,
    подключать runtime LiteLLM в маленький сервис не тащим.
    """
    if not thresholds:
        return results
    kept: list[dict[str, Any]] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        entity_type = item.get("entity_type")
        if not isinstance(entity_type, str):
            # Без типа (нарушение контракта анализатора) считаем в один
            # ящик «UNKNOWN» — не теряем вхождение и не роняем endpoint.
            entity_type = "UNKNOWN"
        threshold = thresholds.get(entity_type, thresholds.get("ALL"))
        if threshold is None:
            kept.append(item)
            continue
        score = item.get("score")
        if score is not None and float(score) >= float(threshold):
            kept.append(item)
    return kept


async def analyze_counts(text: str, cfg: dict[str, Any]) -> dict[str, int] | None:
    """Посчитать совпадения через боевой анализатор.

    None означает «проверить не удалось» — вызывающий код отвечает 503.
    Значения и позиции спанов здесь отфильтрованы: наружу идёт только
    Counter по типам, текст ответа никогда не содержит ПДн.
    """
    payload: dict[str, Any] = {"text": text, "language": cfg["language"]}
    if cfg["entities"]:
        # Тот же список, что у боевого guardrail-а: чего нет в списке —
        # анализатор не искал бы, значит превью не должно его учитывать.
        payload["entities"] = cfg["entities"]
    started = time.monotonic()
    try:
        response = await _http().post(
            f"{cfg['analyzer']}/analyze",
            json=payload,
            headers={"Accept": "application/json"},
            timeout=httpx.Timeout(cfg["timeout"]),
        )
    except httpx.RequestError:
        return None
    if response.status_code >= 400:
        # Тело ошибки не логируем вообще: анализатор может процитировать
        # вход, а вход — это ПДн.
        return None
    if "application/json" not in response.headers.get("Content-Type", ""):
        return None
    try:
        results = response.json()
    except ValueError:
        return None
    if not isinstance(results, list):
        return None
    elapsed = time.monotonic() - started
    counts = Counter()
    # Фильтр уже нормализовал тип (UNKNOWN для безтиповых), поэтому доступ
    # по ключу безопасен: соответствие один-к-одному с фильтром.
    for item in apply_threshold_filter(results, cfg["thresholds"]):
        counts[item["entity_type"] if isinstance(item.get("entity_type"), str)
               else "UNKNOWN"] += 1
    print(
        f"pii-preview: готово за {elapsed:.2f}с: "
        + (", ".join(f"{t}={n}" for t, n in sorted(counts.items())) or "чисто")
    )
    return dict(counts)


@app.get("/health")
async def health() -> dict[str, str]:
    """Живость для compose-healthcheck. Без ключа: он только показывает,
    что процесс отвечает; данные через /pii/preview не идут."""
    return {"status": "ok"}


@app.post("/pii/preview")
async def preview(request: Request, _: None = Depends(require_valid_key)) -> JSONResponse:
    # Тело читаем вручную, а не pydantic-моделью, чтобы дать точные 400
    # на «нет поля text» и «text не строка» вместо общей валидации.
    try:
        body = await request.json()
    except ValueError:
        raise HTTPException(status_code=400, detail="тело не разбирается как JSON") from None
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="ожидается JSON-объект {\"text\": ...}")
    text = body.get("text")
    if not isinstance(text, str):
        raise HTTPException(status_code=400, detail='обязательно поле "text" (строка)')

    cfg = guardrail_settings()
    # Лимит — те же байты, от которых боевой путь начинает резать на куски
    # (presidio_analyze_chunk_size_bytes). Молча считать по куску было бы
    # враньём: превью говорит честно — «текст слишком большой, разбейте».
    if len(text.encode("utf-8")) > cfg["chunk"]:
        raise HTTPException(
            status_code=413,
            detail=(f"текст длиннее {cfg['chunk']} байт; "
                    "разбейте на части или прогоните боевой запрос"),
        )

    counts: dict[str, int] | None
    if not text.strip():
        # Пустой/пробельный текст боевой путь в /analyze не отправляет
        # (штатный хук пропускает его, иначе анализатор отвечает 400).
        # Превью повторяет это: «пусто» и «анализатор упал» — разные вещи.
        counts = {}
    else:
        counts = await analyze_counts(text, cfg)
    if counts is None:
        raise HTTPException(
            status_code=503,
            detail="анализатор недоступен или ответил невалидно",
        )
    # Отдельно от success-пути таймируем обработку выше, поэтому тут уже
    # известен итог; текст в ответ не попадает — только агрегаты.
    return JSONResponse({
        "found": bool(counts),
        "total": sum(counts.values()),
        "entities": dict(sorted(counts.items())),
        "language": cfg["language"],
        "chars": len(text),
    })
