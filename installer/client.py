#!/usr/bin/env python3
"""Клиентская утилита подготовки установки BI.ZONE PAM."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import zipfile
import zlib

from aio import PROFILES, install_aio
from demo_aio import add_web_options, serve
from ha_site import FIELDS
from ha import install_ha
from install_config import config_template, installation_plan, read_install_config
from maintenance import cli as maintenance_cli
from payload import MODES, inspect_bundle, materialize, sha256
from preflight import add_host_options, add_ssh_options, main as preflight, validate_host_options
from stage import stage_bundle
from terminal_wizard import run_wizard


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("inspect", "показать версию, компоненты и режимы установки"),
        ("verify", "проверить содержимое дистрибутива"),
        ("prepare", "подготовить проверенное дерево деплоя для AIO или HA"),
        ("stage", "проверить ВМ и передать дерево деплоя по SSH"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("bundle", type=Path)
        command.add_argument("--sha256", help="сверить общий SHA-256 с выданной поставщиком суммой")
        if name == "prepare":
            command.add_argument("mode", choices=MODES)
            command.add_argument("output", type=Path)
        if name == "stage":
            command.add_argument("mode", choices=MODES)
            add_host_options(command)
            stage_parser = command
    commands.add_parser("preflight", help="проверить подготовленную ВМ по SSH")
    install = commands.add_parser("install-aio", help="установить AIO на чистую Linux x86_64 ВМ по SSH")
    install.add_argument("bundle", type=Path)
    install.add_argument("--sha256")
    install.add_argument("--domain", required=True)
    install.add_argument("--profile", choices=PROFILES, default="all")
    install.add_argument("--config", type=Path, help="конфигурация инфраструктуры и TLS")
    install.add_argument("--credentials-out", type=Path, required=True)
    add_host_options(install)
    ha = commands.add_parser("install-ha", help="проверить или запустить экспериментальную установку HA на подготовленных Linux-ВМ")
    ha.add_argument("bundle", type=Path)
    ha.add_argument("output", type=Path, help="новый каталог HA на управляющей машине")
    for key, (label, _) in FIELDS.items():
        ha.add_argument("--" + key.replace("_", "-"), help=label)
    ha.add_argument("--site", type=Path, help="папка с inventory и настройками площадки")
    ha.add_argument("--config", type=Path, help="файл выбора внешних зависимостей")
    ha.add_argument("--user")
    add_ssh_options(ha)
    ha.add_argument("--check-only", action="store_true", help="проверить бандл и плейбуки без доступа к ВМ")
    ha.add_argument("--sha256")
    for action, label in (("logs", "снять логи всех контейнеров AIO за 10 минут"),
                          ("uninstall", "удалить контейнеры, сети и тома AIO")):
        manage = commands.add_parser(action, help=label)
        manage.add_argument("--directory", required=True, help="каталог деплоя AIO")
        manage.add_argument("--host", help="адрес ВМ для работы по SSH")
        manage.add_argument("--user", default="")
        manage.add_argument("--port", type=int, default=22)
        add_ssh_options(manage)
        if action == "logs":
            manage.add_argument("--output", type=Path, default=Path("pam-10min.log"))
    plan = commands.add_parser("plan", help="проверить файл параметров и показать состав установки")
    plan.add_argument("mode", choices=MODES)
    plan.add_argument("config", type=Path)
    commands.add_parser(
        "config-template",
        description="Сохраните шаблон командой: python3 pam-installer.pyz config-template > site.json",
    )
    web = commands.add_parser("web", help="открыть локальный веб-мастер установки")
    add_web_options(web)
    wizard = commands.add_parser("wizard", help="интерактивная установка AIO, HA или локального стенда в терминале")
    wizard.add_argument("bundle", type=Path, nargs="?", help="архив PAM; без архива открывается каталог поставок")
    wizard.add_argument("--dist-dir", type=Path, help="каталог дистрибутивов (по умолчанию рядом с инсталлятором)")
    wizard.add_argument("--retry-from", type=Path, help="продолжить запуск локального AIO из каталога мастера")
    wizard.add_argument("--mode", choices=(*MODES, "local"), help="режим ha — экспериментальная установка кластера")
    wizard.add_argument("--operation", choices=("install", "upgrade"), help=argparse.SUPPRESS)
    wizard.add_argument("--from-version", help=argparse.SUPPRESS)
    wizard.add_argument("--pam-port", type=int, help="HTTPS-порт портала локального AIO")
    wizard.add_argument("--config", type=Path, help="переиспользовать сохранённый JSON с настройками инфраструктуры")
    wizard_modes = wizard.add_mutually_exclusive_group()
    wizard_modes.add_argument("--plan-only", action="store_true", help="показать план без развёртывания")
    wizard_modes.add_argument("--check-only", action="store_true", help="проверить HA-плейбуки без доступа к ВМ")
    wizard.add_argument("--sha256")
    if len(sys.argv) > 1 and sys.argv[1] == "preflight":
        return preflight(sys.argv[2:], prog=f"{parser.prog} preflight")
    args = parser.parse_args()
    if args.command == "stage":
        validate_host_options(stage_parser, args)
    if args.command == "install-aio":
        validate_host_options(install, args)
    try:
        if getattr(args, "dist_dir", None) and args.bundle:
            raise ValueError("Укажите либо архив, либо --dist-dir")
        if getattr(args, "sha256", None) and not args.bundle:
            raise ValueError("--sha256 требует явно указанного архива")
        if getattr(args, "sha256", None):
            if not re.fullmatch(r"[a-fA-F0-9]{64}", args.sha256):
                raise ValueError("SHA-256 должен содержать 64 шестнадцатеричных символа")
            with args.bundle.open("rb") as source:
                if sha256(source) != args.sha256.lower():
                    raise ValueError("SHA-256 дистрибутива не совпадает с предоставленной суммой")
        if args.command == "web":
            serve(args, web)
            return 0
        if args.command in ("logs", "uninstall"):
            result = maintenance_cli(args)
        elif args.command == "prepare":
            output = args.output.parent.resolve(strict=True) / args.output.name
            result = materialize(args.bundle, args.mode, output)
        elif args.command == "stage":
            result = stage_bundle(args)
        elif args.command == "install-aio":
            result = install_aio(args)
        elif args.command == "install-ha":
            result = install_ha(args)
        elif args.command == "plan":
            result = installation_plan(args.mode, read_install_config(args.config))
        elif args.command == "config-template":
            result = config_template()
        elif args.command == "wizard":
            result = run_wizard(args, wizard)
        else:
            result = inspect_bundle(args.bundle, verify=args.command == "verify")
    except (
        OSError, EOFError, ValueError, TypeError, KeyError, zipfile.BadZipFile,
        zlib.error, subprocess.TimeoutExpired,
    ) as error:
        print(f"Не удалось прочитать или подготовить дистрибутив: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Операция прервана.", file=sys.stderr)
        return 130
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
