"""Распознаватели секретов и ключей: то, что Presidio из коробки не умеет.

Проект про ПДн, но в промпты попадают и ключи — а незамаскированный ключ
хуже ПДн: по нему сразу можно войти в чужую систему. Поэтому секреты
ловятся отдельными правилами с высокими скорами: здесь цена ложного
негатива (втёк ключ) заметно выше цены ложного позитива.

Типизация намеренно грубая (4 класса, а не 20):
- API_KEY      — ключи внешних сервисов (AWS, Stripe, GitHub, Google);
- SECRET_TOKEN — токены и пароли (Vault, JWT, Basic, «password: …»);
- PRIVATE_KEY  — PEM-блок;
- DB_DSN       — строка подключения к БД с паролем (маскируется целиком:
  утечка возникает уже от вида `user:пароль@host`, а не от передачи
  пароля дальше в тексте).

Fine-grained типизация здесь не нужна: реакция у всех одна — MASK.
Реальные ключи в файлах не хранятся; проверочные значения в тестах
собираются конкатенацией, чтобы tools/check_public_safety.py не принимал
их за настоящие.

Ограничение (остаётся, см. LIMITATIONS): покрываются только известные
форматы. Ключ однострочный «ключ = значение» без ключевого слова падает в
generic-правило и требует энтропии ≥ 3.5 — слабые паролями вида
`password: change-me` маскироваться не будут нарочно, чтобы не ломать
документацию и примеры из конфигов.
"""

from __future__ import annotations

import math
import re

from presidio_analyzer import (
    AnalysisExplanation,
    EntityRecognizer,
    Pattern,
    PatternRecognizer,
    RecognizerResult,
)

# Общие для шаблонов границы: секрет должен быть отдельным словом, иначе
# хвост чужого идентификатора «съедается» в секрет и маскируется лишнее.
_NOT_BEFORE = r"(?<![A-Za-z0-9])"
_NOT_AFTER = r"(?![A-Za-z0-9])"


def _score(name: str, pattern: str, score: float) -> AnalysisExplanation:
    """Объяснение обязательно: /analyze воркера падает с 500 без него."""
    return AnalysisExplanation(
        recognizer=name,
        original_score=score,
        pattern_name=name,
        pattern=pattern,
        validation_result=True,
    )


class SecretPatternRecognizer(PatternRecognizer):
    """Все секреты по шаблону сразу регистрируются языком ru с одним скором.

    Отдельный класс вместо конструктора PatternRecognizer: scorer высокая
    без контекстного буста — сами форматы (AKIA..., hvs., eyJ...) уже
    контекст, слово «ключ» рядом для маскировки не требуется.
    """

    def __init__(self, *, entity: str, name: str, regex: str, score: float) -> None:
        super().__init__(
            supported_entity=entity,
            name=name,
            patterns=[Pattern(name=name, regex=regex, score=score)],
            context=["ключ", "токен", "пароль", "секрет", "token", "key"],
            supported_language="ru",
        )


def _make_pattern_recognizers() -> list:
    """Шаблонные правила. Скор 0.85-0.95: выше порога маскировки 0.4 с запасом."""
    return [
        SecretPatternRecognizer(
            entity="API_KEY",
            name="AwsKeyRecognizer",
            # AWS: Access Key ID фиксированной формы. Secret Access Key
            # отдельного формата не имеет — его ловит generic-правило.
            regex=rf"{_NOT_BEFORE}(?:AKIA|ASIA)[0-9A-Z]{{16}}{_NOT_AFTER}",
            score=0.9,
        ),
        SecretPatternRecognizer(
            entity="API_KEY",
            name="StripeKeyRecognizer",
            regex=rf"{_NOT_BEFORE}(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{{24,}}",
            score=0.9,
        ),
        SecretPatternRecognizer(
            entity="API_KEY",
            name="GithubTokenRecognizer",
            regex=rf"{_NOT_BEFORE}gh[pousr]_[A-Za-z0-9]{{36}}{_NOT_AFTER}",
            score=0.9,
        ),
        SecretPatternRecognizer(
            entity="API_KEY",
            name="GoogleKeyRecognizer",
            # 35 символов после AIza — фиксированная длина Web-ключей Google.
            regex=rf"{_NOT_BEFORE}AIza[A-Za-z0-9_\-]{{35}}{_NOT_AFTER}",
            score=0.9,
        ),
        SecretPatternRecognizer(
            entity="SECRET_TOKEN",
            name="VaultTokenRecognizer",
            regex=rf"{_NOT_BEFORE}hvs\.[A-Za-z0-9_\-]{{20,}}(?![A-Za-z0-9_\-])",
            score=0.9,
        ),
        SecretPatternRecognizer(
            entity="SECRET_TOKEN",
            name="SlackTokenRecognizer",
            regex=rf"{_NOT_BEFORE}xox[abprs]\-[A-Za-z0-9\-]{{10,}}(?![A-Za-z0-9\-])",
            score=0.85,
        ),
        SecretPatternRecognizer(
            entity="SECRET_TOKEN",
            name="JwtRecognizer",
            # Три base64url-сегмента через точки; минимальные длины — отсекают
            # обрывки вида eyJ...CJ9., а не настоящие токены.
            regex=(
                rf"{_NOT_BEFORE}eyJ[A-Za-z0-9_\-]{{8,}}\."
                rf"[A-Za-z0-9_\-]{{8,}}\.[A-Za-z0-9_\-]{{8,}}(?![A-Za-z0-9_\-])"
            ),
            score=0.9,
        ),
        SecretPatternRecognizer(
            entity="SECRET_TOKEN",
            name="BasicAuthRecognizer",
            # base64 учётки из заголовка / Inline-записи без расшифровки:
            # раскладывать на логин/пароль не нужно, маскируется и так всё.
            regex=r"(?i)(?<![A-Za-z0-9])basic\s+[A-Za-z0-9+/=]{16,}",
            score=0.85,
        ),
        SecretPatternRecognizer(
            entity="DB_DSN",
            name="DsnRecognizer",
            # Маскируется вся строка до пробела/кавычки: пароль в DSN виден
            # даже в «user:***@host» — форма записи уже утечка.
            regex=(
                r"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)"
                r"://[^\s:@/\"']+:[^\s@/\"']+@[^\s\"']+"
            ),
            score=0.95,
        ),
        SecretPatternRecognizer(
            entity="PRIVATE_KEY",
            name="PemBlockRecognizer",
            # DOTALL включён глобально (global_regex_flags в analyzer.yaml),
            # поэтому блок с переносами схлопывается в один спан.
            regex=(
                r"-----BEGIN [A-Z ]*PRIVATE KEY\-{3,}"
                r"[\s\S]*?"
                r"-----END [A-Z ]*PRIVATE KEY\-{3,}"
            ),
            score=0.95,
        ),
    ]


def _entropy(value: str) -> float:
    """Энтропия Шеннона (бит) по символам значения."""
    if not value:
        return 0.0
    freq: dict = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    total = len(value)
    return -sum((n / total) * math.log2(n / total) for n in freq.values())


class GenericSecretRecognizer(EntityRecognizer):
    """«ключ = значение» без видимого формата: `API_KEY=…`, `password: …`.

    Свой analyze, а не PatternRecognizer: тип зависит от того, какое
    ключевое слово сработало (api key → API_KEY, прочее → SECRET_TOKEN),
    а значение надо дополнительно проверить на энтропию — иначе замаскируются
    документы и примеры вида `password: change-me`, где слева стоит
    «настоящее» слово, а справа — читаемый текст.
    """

    ENTITY_RE = re.compile(
        r"(?i)(?<![A-Za-z0-9])(api[_\-]?key|secret|token|password|passwd)"
        r"\s*[:=]\s*(?![\s:=])([A-Za-z0-9_\-\./+=]{16,})"
    )
    # Префиксы, за которые давно отвечает специфичное правило выше: если
    # внутри значения видно AKIA…/ghp_…/hvs. и т.п., generic-правило
    # молчит — иначе два распознавателя претендуют на один спан, и слияние
    # (dedupe_overlaps) иногда оставляет слишком общий тип SECRET_TOKEN.
    KNOWN_PREFIX_RE = re.compile(
        r"^(?:gh[pousr]_|AKIA|ASIA|sk_(?:live|test)_|rk_(?:live|test)_"
        r"|AIza|hvs\.|xox[abprs]\-)"
    )
    # 3.5 бита — граница между осмысленным текстом (2.5-3.3) и случайной
    # строкой (4+). Подобрана так, чтобы `change-me` и словарные пароли
    # не маскировались, а 16+ случайных символов всегда проходили.
    ENTROPY_MIN = 3.5

    def __init__(self) -> None:
        super().__init__(
            supported_entities=["API_KEY", "SECRET_TOKEN"],
            name="GenericSecretRecognizer",
            supported_language="ru",
            context=["ключ", "токен", "пароль", "секрет", "token", "key", "password"],
        )

    def analyze(self, text, entities, nlp_artifacts=None):
        if entities and not ({"API_KEY", "SECRET_TOKEN"} & set(entities)):
            return []
        results = []
        for match in self.ENTITY_RE.finditer(text):
            value = match.group(2)
            if self.KNOWN_PREFIX_RE.match(value):
                continue
            if _entropy(value) < self.ENTROPY_MIN:
                # Слабое значение справа: это слово в документе, а не секрет.
                continue
            entity = "API_KEY" if match.group(1).lower().startswith("api") else "SECRET_TOKEN"
            score = 0.6
            results.append(
                RecognizerResult(
                    entity_type=entity,
                    start=match.start(1),
                    end=match.end(2),
                    score=score,
                    analysis_explanation=_score(self.name, self.ENTITY_RE.pattern, score),
                )
            )
        return results


def get_secret_recognizers() -> list:
    return _make_pattern_recognizers() + [GenericSecretRecognizer()]
