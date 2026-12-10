"""Transfer a verified deployment tree to the selected host."""
import gzip
from pathlib import Path, PurePosixPath
import shlex
import subprocess
import tarfile
import tempfile

from payload import inspect_bundle, materialize
from preflight import check_facts, probe, ssh_command, ssh_environment, ssh_session

RECEIVE = r"""
set -eu
dest=$1
required=$2
parent=$(dirname -- "$dest")

if [ -e "$dest" ] || [ -L "$dest" ]; then
    exit 41
fi
if [ ! -d "$parent" ] || [ ! -w "$parent" ]; then
    exit 42
fi
available=$(df -Pk -- "$parent" | awk 'NR == 2 {print $4}')
case "$available" in
    ''|*[!0-9]*) exit 43 ;;
esac
if [ "$available" -lt "$required" ]; then
    exit 43
fi
tmp=$(mktemp -d -- "$parent/.pam-stage.XXXXXXXX") || exit 44
cleanup() { rm -rf -- "$tmp"; }
trap cleanup EXIT
trap 'exit 46' HUP INT TERM
tar --no-same-owner -xzf - -C "$tmp" || exit 45
chmod 700 -- "$tmp" || exit 45
mv -T -n -- "$tmp" "$dest" && [ ! -e "$tmp" ] || exit 41
"""

STAGE_ERRORS = {
    41: "Каталог назначения уже существует или был создан параллельной операцией",
    42: "Родительский каталог на узле отсутствует или недоступен для записи",
    43: "На узле мало свободного места или его не удалось измерить",
    44: "Не удалось создать временный каталог на узле",
    45: "Узел не смог распаковать полученный набор файлов",
}


def transfer(tree, args, size):
    kib = (size + 1023) // 1024
    command = ssh_command(args, shlex.join(("sh", "-c", RECEIVE, "pam-stage", args.directory, str(kib))))
    interrupted = False
    with subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env=ssh_environment(args),
    ) as remote:
        try:
            with remote.stdin as pipe, gzip.GzipFile(
                fileobj=pipe, mode="wb", mtime=0, compresslevel=1
            ) as compressed:
                with tarfile.open(fileobj=compressed, mode="w|") as archive:
                    archive.add(tree, arcname=".")
        except BrokenPipeError:
            interrupted = True
        status = remote.wait()
    if status:
        raise ValueError(STAGE_ERRORS.get(status, f"Передача по SSH завершилась с кодом {status}"))
    if interrupted:
        raise ValueError("Соединение было закрыто до передачи всех файлов")


def check_target(args):
    directory = PurePosixPath(args.directory)
    if directory == PurePosixPath("/"):
        raise ValueError("Для размещения нужен новый каталог, отдельный от корня файловой системы")
    args.directory = directory.as_posix()
    args.role = "aio-main" if args.mode == "aio" else "ha-controller"
    facts = probe(args)
    issues = check_facts(facts, args.role)
    if issues:
        raise ValueError("Проверка ВМ: " + ". ".join(issues))
    return facts


def stage_bundle(args):
    with ssh_session(args):
        check_target(args)
        summary = inspect_bundle(args.bundle)
        size = summary["modes"][args.mode]["bytes"]
        with tempfile.TemporaryDirectory(prefix="pam-stage-") as directory:
            tree = Path(directory) / "deployment"
            result = materialize(args.bundle, args.mode, tree)
            transfer(tree, args, size)
    return {**result, "host": args.host, "directory": args.directory}
