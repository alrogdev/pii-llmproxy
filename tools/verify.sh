#!/usr/bin/env bash
# Приёмочная проверка стенда одной командой.
#
#   tools/verify.sh          # дымовой тест + бесплатные наборы
#   tools/verify.sh --paid   # плюс сквозные вызовы модели (тратит бюджет)
#
# Требует запущенный стек (docker compose up -d) и права на docker.
set -euo pipefail

cd "$(dirname "$0")/.."
PAID=0
[[ "${1:-}" == "--paid" ]] && PAID=1

fail=0

run() {   # run <файл> — успех, если все кейсы прошли (passed == total)
    local file="$1"
    docker compose cp "presidio/tests/$file" "litellm:/tmp/$file" >/dev/null
    local out json passed total
    out=$(docker compose exec -T litellm python "/tmp/$file" 2>&1 || true)
    json=$(grep -oE '\{"passed":[^}]*\}' <<<"$out" | tail -1)
    passed=$(sed -E 's/.*"passed": ([0-9]+).*/\1/' <<<"$json")
    total=$(sed -E 's/.*"total": ([0-9]+).*/\1/' <<<"$json")
    if [[ -n "$passed" && "$passed" == "$total" ]]; then
        echo "  OK   $file ($passed/$total)"
    else
        echo "  FAIL $file — ${passed:-?}/${total:-?}"
        grep -E 'FAIL|passed|Error|Traceback' <<<"$out" | head -10 | sed 's/^/       /'
        fail=1
    fi
}

echo "== состояние сервисов =="
docker compose ps --format 'table {{.Name}}\t{{.Status}}' | sed 's/^/  /'
if docker compose ps --format '{{.Status}}' | grep -qE 'unhealthy|Exit|Restarting'; then
    echo "  FAIL: есть нездоровые или перезапускающиеся сервисы"
    fail=1
fi

echo "== дымовой тест (3 вызова модели) =="
run smoke.py

echo "== распознавание =="
run test_matrix.py
run review_regression.py
run review2_regression.py
run test_token_normalize.py
run test_detect.py
run test_tool_calls.py

echo "== внешние ссылки (tools/check_links.py) =="
# Проба сети: timeout 8 с на всю попытку, внутри urlopen с таймаутом 5 с.
# Без интернета шаг пропускается с пометкой, а не валит проверку.
if timeout 8 python3 -c "import urllib.request as u; u.urlopen(u.Request('https://github.com', headers={'User-Agent': 'linkcheck-probe'}), timeout=5)" >/dev/null 2>&1; then
    if python3 tools/check_links.py; then
        echo "  OK   внешние ссылки"
    else
        echo "  FAIL внешние ссылки (см. таблицу выше)"
        fail=1
    fi
else
    echo "  SKIP внешние ссылки — нет сети"
fi

echo "== FAIL-OPEN за последний час =="
if docker compose logs --since 1h litellm 2>/dev/null | grep -q FAIL-OPEN; then
    echo "  WARN: были запросы без маскировки (FAIL-OPEN) — проверьте анализатор"
else
    echo "  OK   FAIL-OPEN нет"
fi

if [[ $PAID -eq 1 ]]; then
    echo "== сквозной путь (платно) =="
    run e2e_matrix.py
fi

if [[ $fail -eq 0 ]]; then
    echo "ИТОГ: проверки пройдены"
else
    echo "ИТОГ: есть провалы (см. выше)"
fi
exit $fail
