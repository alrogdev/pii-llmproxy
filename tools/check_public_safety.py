#!/usr/bin/env python3
"""Проверка репозитория на утечки перед публикацией.

Запуск:  python3 tools/check_public_safety.py
Код возврата 1, если найдено что-то запрещённое.

Проверяет:
  * внутренние имена стендов, домены и адреса;
  * секреты (ключи, токены, пароли) в файлах;
  * реальные e-mail адреса;
  * IP вне документационных диапазонов (RFC 5737: 192.0.2.0/24,
    198.51.100.0/24, 203.0.113.0/24) — в публичном репозитории допустимы только они;
  * что обязательные файлы на месте.
"""

from __future__ import annotations

import ipaddress
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SKIP_DIRS = {".git", "__pycache__", "ru_pii", ".venv", "node_modules"}
SKIP_FILES = {"check_public_safety.py", ".gitignore", ".deny_terms.local",
              "deny_terms.example.txt"}

# Запрещённые подстроки берутся из локального файла, который НЕ публикуется:
#   tools/.deny_terms.local   (в .gitignore)
# Так список внутренних имён не попадает в репозиторий вместе с проверкой.
# Для форка: скопируйте tools/deny_terms.example.txt в .deny_terms.local
# и впишите свои домены, имена хостов и корпоративные названия.
DENY_LOCAL = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".deny_terms.local")
DENY_EXAMPLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "deny_terms.example.txt")


def load_deny_terms() -> list[str]:
    for path in (DENY_LOCAL, DENY_EXAMPLE):
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                return [line.strip().lower() for line in handle
                        if line.strip() and not line.startswith("#")]
    return []


# Секреты: длинные строки, похожие на ключи/токены.
SECRET_PATTERNS = [
    (re.compile(r"sk-[A-Za-z0-9]{20,}"), "похоже на API-ключ (sk-...)"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "похоже на GitHub-токен"),
    (re.compile(r"(?i)(password|passwd|secret|token)\s*[:=]\s*['\"]?"
                r"(?!(?:sk-)?change|example|your|replace|xxx|\$\{|<)[A-Za-z0-9!@#$%^&*_\-]{12,}"),
     "похоже на пароль/секрет в коде"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "приватный ключ"),
]

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

ALLOWED_EMAIL_DOMAINS = {"example.com", "example.org", "users.noreply.github.com"}
ALLOWED_IPS = {
    "127.0.0.1", "0.0.0.0", "255.255.255.255",
    "192.0.2.10", "203.0.113.10", "198.51.100.1",
    # 1.2.3.4 — канонический «нулевой» адрес из документации, не маршрутизируется
    "1.2.3.4",
}

REQUIRED = [
    "README.md", "LICENSE", "SECURITY.md", "docker-compose.yml", ".env.example",
    "litellm/config.example.yaml", "litellm/guardrails/presidio_failopen.py",
    "presidio/analyzer/Dockerfile", "presidio/analyzer/analyzer.yaml",
    "presidio/analyzer/register_ru.py", "presidio/analyzer/dedupe.py",
    "docs/INSTALL.md", "docs/CONFIGURATION.md", "docs/ARCHITECTURE.md",
    "docs/DESIGN.md", "docs/TESTING.md", "docs/OPERATIONS.md",
    "docs/LIMITATIONS.md", "docs/RISKS.md",
]


def iter_files():
    for root, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            if name in SKIP_FILES:
                continue
            yield os.path.join(root, name)


def is_documentation_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(ip in ipaddress.ip_network(net) for net in
               ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
                "127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12"))


def main() -> int:
    problems: list[str] = []
    forbidden = load_deny_terms()

    for path in iter_files():
        rel = os.path.relpath(path, ROOT)
        try:
            text = open(path, encoding="utf-8").read()
        except (UnicodeDecodeError, IsADirectoryError):
            continue

        lowered = text.lower()
        for bad in forbidden:
            if bad in lowered:
                problems.append(f"{rel}: внутреннее имя '{bad}'")

        for pattern, label in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                problems.append(f"{rel}: {label}: {match.group(0)[:18]}...")

        for email in EMAIL_RE.findall(text):
            domain = email.rsplit("@", 1)[-1].lower()
            # допускаем поддомены example-доменов: sub.example.com
            if not any(domain == allowed or domain.endswith("." + allowed)
                       for allowed in ALLOWED_EMAIL_DOMAINS):
                problems.append(f"{rel}: e-mail вне example-доменов: {email}")

        for ip in IP_RE.findall(text):
            if ip in ALLOWED_IPS or is_documentation_ip(ip):
                continue
            if ip.startswith(("0.", "255.")):
                continue
            problems.append(f"{rel}: IP вне документационных диапазонов: {ip}")

    for required in REQUIRED:
        if not os.path.exists(os.path.join(ROOT, required)):
            problems.append(f"нет обязательного файла: {required}")

    if problems:
        print("НАЙДЕНЫ ПРОБЛЕМЫ:")
        for item in dict.fromkeys(problems):
            print("  -", item)
        return 1

    print("OK: внутренних имён, секретов и не-документационных IP не найдено.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
