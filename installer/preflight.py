#!/usr/bin/env python3
"""Read-only SSH preflight for a prepared PAM Linux host."""
import argparse
from contextlib import contextmanager
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import subprocess
import sys
import tempfile

from ubuntu_ha import UBUNTU_POSTGRES

DEFAULT_KNOWN_HOSTS = Path("~/.ssh/known_hosts")
KEY_SSH_OPTIONS = ("BatchMode=yes", "IdentitiesOnly=yes")
PASSWORD_SSH_OPTIONS = (
    "BatchMode=no", "PreferredAuthentications=password", "PasswordAuthentication=yes",
    "PubkeyAuthentication=no", "NumberOfPasswordPrompts=1",
)


@contextmanager
def ssh_session(args):
    password = getattr(args, "ssh_password", None)
    if password is None or getattr(args, "askpass_dir", None) is not None:
        yield
        return
    with tempfile.TemporaryDirectory(prefix="pam-ssh-") as directory:
        root = Path(directory)
        helper = root / "askpass"
        helper.write_text('#!/bin/sh\nexec /bin/cat -- "${0%/*}/password"\n')
        helper.chmod(0o700)
        descriptor = os.open(root / "password", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            file.write(password + "\n")
        args.askpass_dir = root
        try:
            yield
        finally:
            del args.askpass_dir


def ssh_environment(args):
    directory = getattr(args, "askpass_dir", None)
    if directory is not None:
        return {**os.environ, "SSH_ASKPASS": str(directory / "askpass"), "SSH_ASKPASS_REQUIRE": "force"}
    return None

REMOTE_PROBE = r"""
set -eu
role=$1
requested_dir=$2
export LC_ALL=C

printf 'system=%s\n' "$(uname -s)"
printf 'machine=%s\n' "$(uname -m)"
if [ -r /etc/os-release ]; then
    awk -F= '$1 == "ID" || $1 == "VERSION_ID" {
        value = substr($0, index($0, "=") + 1)
        gsub(/"/, "", value)
        print tolower($1) "=" value
    }' /etc/os-release
fi

if [ "$role" != ha-infra ]; then
    docker_version=$(docker version --format '{{.Server.Version}}' 2>/dev/null) || docker_version=
    compose_version=$(docker compose version --short 2>/dev/null) || compose_version=
    printf 'docker=%s\n' "$docker_version"
    printf 'compose=%s\n' "$compose_version"
fi

case "$role" in
    aio-main|aio-workers)
        if command -v jq >/dev/null 2>&1; then echo jq=yes; else echo jq=no; fi
        make_version=$(make --version 2>/dev/null | awk '/^GNU Make / {print $3}')
        printf 'make=%s\n' "$make_version"
        ;;
    ha-app|ha-infra)
        python3 -c 'import sys; print("python=" + ".".join(map(str, sys.version_info[:3])))' 2>/dev/null || true
        if [ "$(id -u)" -eq 0 ] || sudo -n true 2>/dev/null; then
            printf 'become=yes\n'
        fi
        ;;
esac

dir=$requested_dir
while [ ! -e "$dir" ] && [ ! -L "$dir" ] && [ "$dir" != / ]; do
    dir=$(dirname -- "$dir")
done
if [ -d "$dir" ]; then
    printf 'path_directory=yes\n'
    if [ -w "$dir" ]; then
        printf 'path_writable=yes\n'
    fi
    available=$(df -Pk -- "$dir" 2>/dev/null | awk 'NR == 2 {print $4}')
    filesystem=$(findmnt -n -o FSTYPE -T "$dir" 2>/dev/null) || filesystem=
    printf 'available_kib=%s\n' "$available"
    printf 'filesystem=%s\n' "$filesystem"
fi
printf 'probe_complete=yes\n'
"""

GIB_KIB = 1024 * 1024
ROLES = ("aio-main", "aio-workers", "ha-app", "ha-infra", "ha-controller")


def version(value):
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:[-+][\w.+-]+)?", value)
    return tuple(map(int, match.groups())) if match else (0, 0, 0)


def parse_facts(output):
    facts = {}
    keys = {
        "system", "machine", "id", "version_id", "docker", "compose", "make",
        "jq", "python", "become", "path_directory", "path_writable",
        "available_kib", "filesystem", "probe_complete",
    }
    for line in output.splitlines():
        key, _, value = line.partition("=")
        if key in keys:
            facts[key] = value
    if facts.pop("probe_complete", None) != "yes":
        raise ValueError("На хосте не завершилась проверка")
    return facts


def check_facts(facts, role):
    issues = []
    if facts.get("system") != "Linux":
        issues.append("Нужен Linux")
    if facts.get("machine") != "x86_64":
        issues.append("Для текущей поставки нужна архитектура x86_64")
    if role != "ha-infra":
        if version(facts.get("docker", "")) <= (25, 0, 5):
            issues.append("Нужен доступ к Docker Engine версии выше 25.0.5")
        if version(facts.get("compose", "")) < (2, 20, 3):
            issues.append("Нужен Docker Compose версии 2.20.3 или новее")
    if facts.get("path_directory") != "yes":
        issues.append("Путь установки или его родитель не является доступной директорией")
    if role.startswith("aio-"):
        make_version = facts.get("make", "")
        if re.fullmatch(r"\d+\.\d+", make_version):
            make_version += ".0"
        if version(make_version) < (4, 3, 0):
            issues.append("Нужен GNU Make версии 4.3 или новее")
        if facts.get("path_writable") != "yes":
            issues.append("SSH-пользователю нужна запись в путь установки или его родителя")
        if not facts.get("filesystem") or facts["filesystem"] == "tmpfs":
            issues.append("Нужна определяемая постоянная файловая система (findmnt)")
        available = facts.get("available_kib", "")
        if not available.isdecimal() or int(available) < 20 * GIB_KIB:
            issues.append("Штатная AIO-проверка требует 20 ГиБ в каталоге деплоя")
    elif role != "ha-controller":
        system = facts.get("id", "")
        release = facts.get("version_id", "")
        if not (system in ("altlinux", "alt", "altsp") or (system == "astra" and release.startswith("1.8"))
                or (system == "ubuntu" and release in UBUNTU_POSTGRES)):
            ubuntu_versions = ", ".join(UBUNTU_POSTGRES)
            issues.append(f"Для HA нужна Astra 1.8, ALT SP 10.2 или Ubuntu LTS {ubuntu_versions}")
        if version(facts.get("python", "")) < (3, 7, 0):
            issues.append("Для удалённого запуска Ansible Core 2.17 нужен Python 3.7 или новее")
        if facts.get("become") != "yes":
            issues.append("Для этой проверки нужен root или sudo без запроса пароля")
    return issues


def valid_host(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(
            len(host) <= 253 and all(
                re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                for label in host.removesuffix(".").split(".")
            )
        )


def ssh_command(args, remote_command):
    known_hosts = str(args.known_hosts).replace("\\", "\\\\").replace('"', '\\"')
    password_mode = getattr(args, "askpass_dir", None) is not None
    options = PASSWORD_SSH_OPTIONS if password_mode else KEY_SSH_OPTIONS
    auth = [argument for option in options for argument in ("-o", option)]
    if not password_mode:
        auth.extend(("-i", str(args.identity)))
    return [
        "ssh", "-T", "-F", "/dev/null", "-p", str(args.port),
        *auth, "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=20", "-o", "ServerAliveCountMax=3",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", f'UserKnownHostsFile="{known_hosts}"',
        "-l", args.user, args.host,
        remote_command,
    ]


def probe(args):
    with ssh_session(args):
        command = ssh_command(args, shlex.join(("sh", "-s", "--", args.role, args.directory)))
        completed = subprocess.run(
            command, input=REMOTE_PROBE, capture_output=True, text=True, timeout=45, check=False,
            env=ssh_environment(args),
        )
    if completed.returncode:
        # Remote banners and diagnostics are outside our control. Keep them out of JSON.
        raise ValueError(
            f"SSH завершился с кодом {completed.returncode}. "
            "Проверьте адрес хоста, данные для входа и запись сервера в known_hosts."
        )
    return parse_facts(completed.stdout)


def add_host_options(parser):
    parser.add_argument("host")
    parser.add_argument("--user", required=True)
    parser.add_argument("--port", type=int, default=22)
    add_ssh_options(parser, required=True)
    parser.add_argument("--directory", required=True)


def add_ssh_options(parser, required=False):
    auth = parser.add_mutually_exclusive_group(required=required)
    auth.add_argument("--identity", type=Path, help="приватный SSH-ключ пользователя")
    auth.add_argument("--password-file", type=Path, help="файл с паролем SSH")
    parser.add_argument("--known-hosts", type=Path, default=DEFAULT_KNOWN_HOSTS,
                        help="файл доверенных ключей SSH-серверов (по умолчанию ~/.ssh/known_hosts)")


def validate_ssh_access(args, *, require_known_hosts=True):
    if not re.fullmatch(r"[a-zA-Z_][\w.-]*", args.user or "", re.ASCII):
        raise ValueError("Укажите допустимое имя SSH-пользователя")
    if getattr(args, "password_file", None) is not None and not hasattr(args, "ssh_password"):
        try:
            args.ssh_password = args.password_file.expanduser().read_text(encoding="utf-8").removesuffix("\n")
        except (OSError, UnicodeError) as error:
            raise ValueError("Не удалось прочитать файл пароля SSH") from error
    secret = getattr(args, "ssh_password", None)
    key = getattr(args, "identity", None)
    if secret is not None:
        if key is not None or not isinstance(secret, str) or not secret or any(c in secret for c in "\r\n\0"):
            raise ValueError("Укажите один способ входа по SSH и непустой пароль без переноса строки")
    elif key is None:
        raise ValueError("Укажите приватный SSH-ключ или пароль")
    else:
        args.identity = key.expanduser().resolve()
        if not args.identity.is_file():
            raise ValueError("Файл приватного SSH-ключа не найден")
    if not require_known_hosts:
        return
    args.known_hosts = (getattr(args, "known_hosts", None) or DEFAULT_KNOWN_HOSTS).expanduser().resolve()
    if not args.known_hosts.is_file():
        raise ValueError(f"Файл доверенных ключей SSH-серверов не найден: {args.known_hosts}")


def validate_host_options(parser, args):
    try:
        validate_host_target(args)
    except ValueError as error:
        parser.error(str(error))


def validate_host_target(args):
    directory = PurePosixPath(args.directory)
    if not valid_host(args.host) or not re.fullmatch(r"[a-zA-Z_][\w.\-]*", args.user, re.ASCII):
        raise ValueError("Укажите IP или DNS-имя хоста и имя SSH-пользователя")
    if not 1 <= args.port <= 65535:
        raise ValueError("Недопустимый SSH-порт")
    if not directory.is_absolute() or ".." in directory.parts or any(
        ord(char) < 32 for char in args.directory
    ):
        raise ValueError("Нужен абсолютный путь установки без перехода к родительскому каталогу")
    validate_ssh_access(args)


def main(argv=None, prog=None):
    parser = argparse.ArgumentParser(description=__doc__, prog=prog)
    parser.add_argument("role", choices=ROLES)
    add_host_options(parser)
    args = parser.parse_args(argv)
    validate_host_options(parser, args)
    result = {"host": args.host, "role": args.role, "directory": args.directory}
    try:
        facts = probe(args)
        result["facts"] = facts
        result["issues"] = check_facts(facts, args.role)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        result["issues"] = [str(error)]
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return int(bool(result["issues"]))


if __name__ == "__main__":
    sys.exit(main())
