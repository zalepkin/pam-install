"""Diagnostics and removal for a single AIO Compose deployment."""
from contextlib import contextmanager, nullcontext
import fcntl
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

from preflight import ssh_command, ssh_environment, ssh_session, validate_host_target


# Verify the Compose input path on every container before acting on the project.
SCRIPT = r"""
set -eu
cd -- "$1"
directory=$(pwd -P)
project=$2
action=$3
shift 3
if [ "$project" = bpam-all ]; then
    config="$directory/compose/stacks/all.compose.yml"
    [ -f "$config" ] && [ -f Makefile ] || exit 41
    if [ "$action" = uninstall ]; then
        mkdir /tmp/pam-aio-install.lock || exit 45
        trap 'rmdir /tmp/pam-aio-install.lock' EXIT
    fi
else
    config="$directory/lab.compose.json"
    [ -f "$config" ] || exit 41
fi
ids=$(docker ps -aq --no-trunc --filter "label=com.docker.compose.project=$project")
[ -n "$ids" ] || exit 42
for id in $ids; do
    files=$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$id")
    [ "${files%%,*}" = "$config" ] || exit 43
done
if [ "$action" = logs ]; then
    failed=0
    for id in $ids; do
        name=$(docker inspect --format '{{.Name}}' "$id") || { failed=1; continue; }
        printf '\n=== %s ===\n' "$name"
        docker logs --timestamps --since "$1" --until "$2" "$id" 2>&1 || failed=1
    done
    exit "$failed"
fi
if [ "$project" = bpam-all ]; then
    set -- -f "$config" -f compose/overlays/all.compose.yml --env-file envs/.env \
        --env-file envs/stacks/all.env --env-file envs/overlays/all.env --env-file .env
    if [ -f compose/external.compose.yml ]; then set -- "$@" -f compose/external.compose.yml; fi
else
    set -- -f "$config"
fi
docker compose -p "$project" "$@" down --remove-orphans --volumes
"""


@contextmanager
def local_lock(root):
    with (root / ".maintenance.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("Для этой установки уже выполняется операция") from error
        yield


def target_name(args):
    return f"{args.user}@{args.host}:{args.port} {args.directory}" if args.host else str(
        Path(args.directory).expanduser().resolve())


def maintain(args, action, output):
    if args.host:
        validate_host_target(args)
        project = "bpam-all"
        directory = args.directory
    else:
        directory = Path(args.directory).expanduser().resolve()
        model = json.loads((directory / "lab.compose.json").read_text())
        project = model.get("name", "")
        if not isinstance(project, str) or not re.fullmatch(r"pam-aio-demo-[0-9a-f]{8}", project):
            raise ValueError("Укажите каталог deployment локального AIO, созданного мастером")
    command = ["sh", "-c", SCRIPT, "pam-maintenance", str(directory), project, action]
    if action == "logs":
        end = datetime.now(timezone.utc)
        command.extend(((end - timedelta(minutes=10)).isoformat(), end.isoformat()))
    elif action != "uninstall" or args.confirm != target_name(args):
        raise ValueError("Для удаления подтвердите точное имя инсталляции")
    lock = local_lock(directory.parent) if not args.host and action == "uninstall" else nullcontext()
    with lock, ssh_session(args) if args.host else nullcontext():
        if args.host:
            command = ssh_command(args, shlex.join(command))
        result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=output,
                                stderr=subprocess.PIPE, env=ssh_environment(args), timeout=600)
    if result.returncode:
        reasons = {41: "Каталог AIO не найден", 42: "Контейнеры этой инсталляции не найдены",
                   43: "Контейнеры проекта относятся к другому каталогу",
                   45: "На ВМ уже выполняется установка или удаление"}
        raise ValueError(reasons.get(result.returncode, f"Команда Docker или SSH завершилась с кодом {result.returncode}"))


def cli(args):
    if args.command == "uninstall":
        target = target_name(args)
        print(f"Будут удалены контейнеры, сети и тома PAM. Файлы каталога останутся.\nЦель: {target}")
        args.confirm = input("Для подтверждения введите цель целиком: ")
        maintain(args, args.command, subprocess.DEVNULL)
        return {"removed": target}
    with tempfile.NamedTemporaryFile(dir=args.output.parent) as log:
        maintain(args, "logs", log)
        log.flush()
        os.link(log.name, args.output)
    return {"logs": str(args.output.resolve())}
