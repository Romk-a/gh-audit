#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")" && pwd)"
if [[ -x "${SCRIPT_DIR}/.venv/bin/python" ]]; then
    PYTHON="${SCRIPT_DIR}/.venv/bin/python"
else
    PYTHON="python3"
fi

CONFIG="${GH_AUDIT_CONFIG:-${SCRIPT_DIR}/projects.json}"

usage() {
    cat <<'EOF'
Использование: ./run.sh [опции] | [подкоманда gh_audit.py ...]

Быстрый просмотр статусов всех отслеживаемых GitHub-проектов.

Режимы:
  (без аргументов)      Параллельная проверка всех проектов: сводная таблица
                        статусов + детали и команда approve для обновлений
  -d, --deep            Глубокая проверка (--local-git --check-tarball --verify-attestations)
  -a, --all             Показать подробные карточки по всем проектам (включая OK)
  -f, --full-diff       Показать полный unified diff для изменённых проектов
  -l, --list            Офлайн-список проектов из projects.json (без сети)
  -i, --interactive     Открыть интерактивный TUI-дашборд gh_audit.py
  -r, --repo OWNER/REPO Проверить только один проект
  -c, --config PATH     Путь к projects.json (или переменная GH_AUDIT_CONFIG)
  -j, --jobs N          Число параллельных потоков (по умолчанию: 6)
  -h, --help            Показать эту справку

Прямой проброс подкоманд gh_audit.py:
  ./run.sh add owner/repo --tag v1.0.0 --trust author
  ./run.sh approve owner/repo --review <review_id> --trust-authors
  ./run.sh set-track owner/repo branch:main --reset-baseline
  ./run.sh remove owner/repo
  ./run.sh check ...
  ./run.sh agent list_projects
  ./run.sh test [test_agent ...]  Запустить тесты в окружении проекта
  ./run.sh watch --once
EOF
}

if [[ $# -gt 0 ]]; then
    case "$1" in
        test)
            shift
            cd "$SCRIPT_DIR"
            printf 'Python: %s\n' "$PYTHON" >&2
            exec "$PYTHON" -m unittest -v "$@"
            ;;
        watch)
            shift
            exec "$PYTHON" "${SCRIPT_DIR}/gh_watch.py" -c "$CONFIG" "$@"
            ;;
        demo|init|add|set-track|remove|list|approve|check|agent|mcp)
            exec "$PYTHON" "${SCRIPT_DIR}/gh_audit.py" -c "$CONFIG" "$@"
            ;;
    esac
fi

MODE="status"
DEEP=0
SHOW_ALL=0
FULL_DIFF=0
ONLY_REPO=""
JOBS=6
EXTRA_ARGS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        -l|--list)
            MODE="list"
            shift
            ;;
        -i|--interactive)
            MODE="interactive"
            shift
            ;;
        -d|--deep)
            DEEP=1
            shift
            ;;
        -a|--all)
            SHOW_ALL=1
            shift
            ;;
        -f|--full-diff)
            FULL_DIFF=1
            shift
            ;;
        -r|--repo)
            ONLY_REPO="${2:?Укажи owner/repo после $1}"
            shift 2
            ;;
        -c|--config)
            CONFIG="${2:?Укажи путь к конфигу после $1}"
            shift 2
            ;;
        -j|--jobs)
            JOBS="${2:?Укажи число потоков после $1}"
            shift 2
            ;;
        *)
            EXTRA_ARGS+=("$1")
            shift
            ;;
    esac
done

if [[ "$MODE" == "list" ]]; then
    exec "$PYTHON" "${SCRIPT_DIR}/gh_audit.py" -c "$CONFIG" list "${EXTRA_ARGS[@]}"
fi

if [[ "$MODE" == "interactive" ]]; then
    I_ARGS=(-c "$CONFIG" --jobs "$JOBS")
    if [[ "$DEEP" -eq 1 ]]; then
        I_ARGS+=(--local-git --check-tarball --verify-attestations)
    fi
    exec "$PYTHON" "${SCRIPT_DIR}/gh_audit.py" "${I_ARGS[@]}" "${EXTRA_ARGS[@]}"
fi

if [[ ${#EXTRA_ARGS[@]} -gt 0 ]]; then
    echo "Неизвестные аргументы: ${EXTRA_ARGS[*]}" >&2
    usage >&2
    exit 2
fi

exec "$PYTHON" - "$SCRIPT_DIR" "$CONFIG" "$DEEP" "$SHOW_ALL" "$FULL_DIFF" "$ONLY_REPO" "$JOBS" <<'PY'
import collections
import os
import pathlib
import sys

script_dir, cfg_raw, deep_s, show_all_s, full_diff_s, only_repo, jobs_s = sys.argv[1:8]
sys.path.insert(0, script_dir)
import gh_audit  # noqa: E402

cfg_path = pathlib.Path(cfg_raw).resolve()
deep = deep_s == "1"
show_all = show_all_s == "1"
full_diff = full_diff_s == "1"
jobs = max(1, int(jobs_s))
c = gh_audit.Color(sys.stdout.isatty())

if not cfg_path.exists():
    print(f"Конфиг не найден: {cfg_path} (создай через ./run.sh init)", file=sys.stderr)
    raise SystemExit(1)

entries = gh_audit.load_projects(cfg_path)
if not entries:
    print(f"В {cfg_path} пока нет проектов. Добавь: ./run.sh add owner/repo")
    raise SystemExit(0)

if only_repo:
    try:
        norm = gh_audit.normalize_repo_name(only_repo)
    except ValueError:
        norm = only_repo
    entries = [e for e in entries if e.repo.lower() == norm.lower()]
    if not entries:
        print(f"Проект {norm} не найден в {cfg_path}", file=sys.stderr)
        raise SystemExit(1)

token = gh_audit.resolve_github_token(None)
api_base = os.environ.get("GH_AUDIT_API_BASE", gh_audit.GITHUB_API)
client = gh_audit.GitHubClient(token=token, api_base=api_base)
git_cache = gh_audit.LocalGitCache()

if sys.stdout.isatty():
    mode_lbl = "deep (local-git + tarball + attestation)" if deep else "auto"
    print(c.dim(f"Проверяю {len(entries)} проект(ов) [{mode_lbl}]..."), end="\r", flush=True)

results = gh_audit._audit_entries_parallel(
    entries=entries,
    client=client,
    check_tarball=deep,
    git_cache=git_cache,
    local_git=True if deep else "auto",
    verify_attestations=deep,
    jobs=jobs,
)

if sys.stdout.isatty():
    print(" " * 76, end="\r", flush=True)

rows = []
for idx, res in enumerate(results, start=1):
    aud_tag = res.get("audited_tag") or "-"
    aud_sha = (res.get("audited_sha") or "-")[:8]
    lat_tag = res.get("latest_tag") or "-"
    lat_sha = (res.get("latest_sha") or "-")[:8]
    audited = f"{aud_tag}@{aud_sha}" if res.get("audited_sha") else "-"
    latest = f"{lat_tag}@{lat_sha}" if res.get("latest_sha") else "-"
    status_cell = gh_audit._format_status_cell(res, c)
    rows.append((str(idx), res["repo"], res["track"], audited, latest, status_cell))

w_idx = max(1, max(len(r[0]) for r in rows))
w_repo = max(6, max(len(r[1]) for r in rows))
w_trk = max(5, max(len(r[2]) for r in rows))
w_aud = max(9, max(len(r[3]) for r in rows))
w_lat = max(9, max(len(r[4]) for r in rows))

tok_badge = c.green("OK") if token else c.yellow("NONE (60 req/h)")
rate_info = f" | Rate left: {client.rate_remaining}" if client.rate_remaining else ""
mode_badge = c.cyan("DEEP") if deep else c.dim("AUTO")
line_w = w_idx + w_repo + w_trk + w_aud + w_lat + 26

print(f"{c.bold('gh-audit')} | Config: {cfg_path.name} | Mode: {mode_badge} | Token: {tok_badge}{rate_info}")
print("-" * line_w)
print(
    f"{'#':>{w_idx}s}  {'Проект':{w_repo}s}  {'Режим':{w_trk}s}  "
    f"{'Проверено':{w_aud}s}  {'Последний':{w_lat}s}  Статус"
)
print("-" * line_w)
for idx_s, repo, trk, aud, lat, st in rows:
    print(f"{idx_s:>{w_idx}s}  {repo:{w_repo}s}  {trk:{w_trk}s}  {aud:{w_aud}s}  {lat:{w_lat}s}  {st}")
print("-" * line_w)

counts = collections.Counter(r["status"] for r in results)
summary_parts = []
if counts["OK"]:
    summary_parts.append(c.green(f"OK: {counts['OK']}"))
if counts["UPDATE"]:
    summary_parts.append(c.yellow(f"UPDATE: {counts['UPDATE']}"))
if counts["UNAUDITED"]:
    summary_parts.append(c.cyan(f"UNAUDITED: {counts['UNAUDITED']}"))
if counts["TAMPERED_TAG"]:
    summary_parts.append(c.red(f"TAMPERED_TAG: {counts['TAMPERED_TAG']}"))
if counts["ERROR"]:
    summary_parts.append(c.red(f"ERROR: {counts['ERROR']}"))
print("Итого: " + " | ".join(summary_parts))

to_print = results if show_all else [r for r in results if r["status"] != "OK"]
for res in to_print:
    gh_audit.print_result(res, c, full_diff=full_diff, config=cfg_path)

exit_code = 0
for res in results:
    if res["status"] in ("TAMPERED_TAG", "ERROR"):
        exit_code = 2
    elif res["status"] in ("UPDATE", "UNAUDITED") and any(
        f["severity"] in ("CRITICAL", "HIGH") for f in res.get("findings", [])
    ):
        exit_code = max(exit_code, 1)
raise SystemExit(exit_code)
PY
