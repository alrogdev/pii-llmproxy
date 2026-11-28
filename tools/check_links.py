#!/usr/bin/env python3
"""Проверка внешних ссылок из markdown/кода: ссылка → HTTP-код.

Собирает URL из *.md, *.py, *.sh, *.yml, *.yaml, *Dockerfile* (без .git) и из
файлов, явно перечисленных в SCAN_ROOTS (NOTICE, Caddyfile — они сканируются
независимо от суффикса), дедуплицирует, проверяет HEAD (при
405/501 — GET) и печатает таблицу «ссылка → код».
Внутренние/плейсхолдерные адреса (localhost, 127.0.0.1, docker-имена сервисов,
*.example.*, URL с «<логин>») пропускаются без проверки.

Редиректы сознательно не разворачиваются (NoRedirect): 3xx — это ровно класс
отказа S1 (ссылка ведёт на переехавший репозиторий), поэтому она попадает в
таблицу как FAIL, а не как OK. Сетевые сбои HEAD/GET обрабатываются так же,
как раньше.

Exit code: 0 — все внешние ссылки 2xx; 1 — есть 3xx/4xx/5xx или недоступные;
2 — без сети (ни одна внешняя ссылка не открылась на уровне соединения).
"""
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCAN_ROOTS = ["README.md", "NOTICE", "CHANGELOG.md", "CONTRIBUTING.md",
              "SECURITY.md", "docs", "research", "presidio", "litellm", "preview", "tools",
              ".github", "docker-compose.yml", "Caddyfile"]
URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#@!$&()*+,;=%-]+")
TEXT_SUFFIXES = (".md", ".py", ".sh", ".yml", ".yaml")
# Хвостовая пунктуация вокруг ссылок в тексте/коде: «)**.», «):», кавычки и т.п.
SKIP_SUFFIX = ".,;:*'\"“”«»)]}>"
SKIP_HOSTS = {"localhost"}
SKIP_PREFIXES = ("https://llm-provider.example.com",
                 "https://llm-gateway.example.com",
                 "https://analyzer.example.internal")
# API-эндпоинты, требующие обязательных query-параметров (422 без них — норма).
PARAM_API_URLS = {"https://datasets-server.huggingface.co/rows"}
# Мёртвые адреса, которые не чиним: brikko.ru — SPDX-строка копирайта вендора
# в вендоренном presidio/analyzer/ru-rec (навигационной ссылкой не является,
# вендоренный код не правим; апстрим жив: github.com/brikkoAI/presidio-ru-recognizers).
KNOWN_DEAD = {"https://brikko.ru"}
UA = {"User-Agent": "pii-llmproxy-link-checker/1.0",
      "Accept": "text/html,application/xhtml+xml"}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Не следуем редиректам: хотим финальный код и видеть протухшие ссылки."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def is_internal_host(host: str) -> bool:
    if host in SKIP_HOSTS:
        return True
    if "." not in host:  # docker-имена сервисов (litellm, presidio-analyzer, x, echo)
        return True
    for marker in ("127.", "10.", "192.168.", "169.254.", "::1"):
        if host.startswith(marker):
            return True
    return host.endswith((".internal", ".example.com", ".local", ".localhost"))


def is_scannable(path: Path) -> bool:
    """Файл внутри каталога из SCAN_ROOTS подлежит сканированию.

    Явно перечисленные в SCAN_ROOTS файлы (NOTICE, Caddyfile) проверяются
    отдельно и этим фильтром не отсекаются — у NOTICE нет суффикса, и раньше
    он выпадал из проверки молча (гейт S1 не покрывал файл-предмет правки).
    """
    return "Dockerfile" in path.name or path.suffix in TEXT_SUFFIXES


def collect_urls() -> dict[str, list[str]]:
    """URL → список мест (<файл>:<строка>)."""
    found: dict[str, list[str]] = {}
    path_set: list[Path] = []
    for entry in SCAN_ROOTS:
        p = ROOT / entry
        if p.is_file():
            path_set.append(p)  # явный файл — без фильтра по расширению
        elif p.is_dir():
            path_set += [q for q in sorted(p.rglob("*")) if is_scannable(q)]
    for path in path_set:
        if not path.is_file() or ".git" in path.parts:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for match in URL_RE.finditer(line):
                url = match.group(0).rstrip(SKIP_SUFFIX)
                if "<" in url or line[match.end():match.end() + 1] == "<":
                    continue  # плейсхолдеры вида github.com/<логин>
                if url in PARAM_API_URLS:  # API с обязательными query-параметрами
                    continue
                try:
                    host = urllib.parse.urlsplit(url).netloc.split("@")[-1]
                except ValueError:
                    continue
                if not host or is_internal_host(host) or url.startswith(SKIP_PREFIXES):
                    continue
                found.setdefault(url, []).append(f"{path.relative_to(ROOT)}:{lineno}")
    return found


def check_url(url: str) -> tuple[int, str]:
    """(код, статус): код 0 — соединение не установилось."""
    for method in ("HEAD", "GET"):
        try:
            req = urllib.request.Request(url, headers=UA, method=method)
            with OPENER.open(req, timeout=15) as resp:
                return resp.status, "OK"
        except urllib.error.HTTPError as e:
            if method == "HEAD" and e.code in (405, 501, 400):
                continue  # HEAD не поддержан — повторяем через GET
            return e.code, "HTTP-ошибка"
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            return 0, f"недоступна ({getattr(e, 'reason', e)})"
    return 0, "недоступна"


def main() -> int:
    collected = collect_urls()
    urls = {u: where for u, where in collected.items() if u not in KNOWN_DEAD}
    skips = [(u, where) for u, where in collected.items() if u in KNOWN_DEAD]
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = dict(zip(urls, pool.map(check_url, urls.keys())))

    width = max((len(u) for u in urls), default=4) + 2
    ok = failed = netfail = 0
    for url in sorted(urls):
        code, status = results[url]
        where = urls[url][0]
        if status == "OK" and 200 <= code < 300:
            verdict, tag = f"{code} OK", "ok"
            ok += 1
        elif code == 0:
            verdict, tag = f"NET {status}", "net"
            netfail += 1
        else:
            verdict, tag = f"{code} FAIL {status}", "fail"
            failed += 1
        print(f"{url:<{width}} {verdict:<34} ({where}) [{tag}]")

    for url, where in skips:
        print(f"{url:<{width}} ОТДЕЛЬНО: мёртвый домен вендора (SPDX-строка)  ({where[0]}) [skip]")

    print(f"\nИТОГ: {ok} OK, {failed} FAIL, {netfail} NET  (внешних ссылок: {len(urls)} проверено, {len(skips)} skip)")
    if ok == 0 and failed == 0 and netfail > 0:
        print("ни одна внешняя ссылка не открылась — похоже, нет сети (exit 2)")
        return 2
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
