"""Interactive, headless frontend for the PAM installer."""
import getpass
from pathlib import Path
import re
import sys
import tempfile
from types import SimpleNamespace

from catalog import LABELS, catalog_dir, discover, variants
from aio import PROFILES, install_aio, validate_portal_domain
from config_storage import storage_options
from demo_aio import Trial
from ha_site import BUNDLED_FIELDS, EXTERNAL_EVENTS_LABEL, PLACEMENT_HINT, REGISTRY_HINT, FIELDS, SECRET_FIELDS, site_model
from ha import install_ha, validate_ha_target
from install_config import port, read_install_config, upgrade_plan, validate_install_config, wizard_plan
from local_aio import free_local_port
from payload import inspect_bundle
from preflight import validate_host_options

SERVICE_LABELS = {
    "postgresql": "PostgreSQL",
    "kafka": "Kafka",
    "storage": "Хранилище записей",
    "tls": "Сертификат портала",
    "load_balancer": "Балансировщик",
}
SOURCE_LABELS = {
    "bundled": "из поставки",
    "existing": "сервис клиента",
    "generated": "сгенерировать",
    "provided": "сертификат клиента",
}


def ask(label, default=None, optional=False):
    hint = f" [{default}]" if default is not None else " [Enter — пропустить]" if optional else ""
    while True:
        print(f"{label}{hint}: ", end="", flush=True, file=sys.stderr)
        answer = sys.stdin.readline()
        if not answer:
            raise EOFError("Ввод прерван")
        text = answer.strip()
        if text:
            return text
        if default is not None:
            return default
        if optional:
            return ""


def choose(label, choices, default="1"):
    for index, (_, description) in enumerate(choices, start=1):
        print(f"  {index}. {description}", file=sys.stderr)
    while True:
        answer = ask(label, default)
        if answer.isascii() and len(answer) <= max(2, len(str(len(choices)))) and answer.isdecimal() and 1 <= int(answer) <= len(choices):
            return choices[int(answer) - 1][0]
        print("Введите номер варианта.", file=sys.stderr)


def yes(label):
    while True:
        answer = ask(label + " (д/н)", "н").casefold()
        if answer in ("д", "да", "y", "yes"):
            return True
        if answer in ("н", "нет", "n", "no"):
            return False
        print("Введите «д» или «н».", file=sys.stderr)


def path_field(label, default=None, optional=False):
    value = ask(label, default, optional)
    return Path(value).expanduser() if value else None


def number(label, default):
    while True:
        value = ask(label, str(default))
        if value.isascii() and value.isdecimal() and len(value) <= 5 and 1 <= int(value) <= 65535:
            return int(value)
        print("Укажите порт от 1 до 65535.", file=sys.stderr)


def optional_file(target, key, label):
    value = path_field(label, optional=True)
    if value is not None:
        target[key] = str(value)


def secret_reference(label, scratch, optional=False):
    choices = [("file", "Указать файл"), ("input", "Ввести скрыто")]
    if optional:
        choices.append(("skip", "Пропустить"))
    method = choose(label, choices)
    if method == "skip":
        return None
    if method == "file":
        return str(path_field(f"{label} · файл"))
    if not sys.stdin.isatty():
        raise ValueError("Для скрытого ввода нужен терминал. Укажите файл или --config")
    value = getpass.getpass(f"{label}: ", stream=sys.stderr)
    if not value:
        raise ValueError("Секрет не может быть пустым")
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=scratch, delete=False) as file:
        file.write(value)
        return file.name


def trusted_transport(target, label, with_client=True):
    optional_file(target, "ca_certificate", f"CA {label}, PEM-файл")
    if with_client:
        optional_file(target, "client_certificate", f"Клиентский сертификат {label}, PEM-файл")
        optional_file(target, "client_key", f"Клиентский ключ {label}, PEM-файл")


def select_services(scratch, mode):
    selection = choose("Режим настройки", (
        ("auto", "Автоматически — компоненты из поставки"),
        ("custom", "Своя инфраструктура — выбрать источник каждого сервиса"),
        ("config", "Переиспользовать настройки инфраструктуры из JSON (по желанию)"),
    ))
    if selection == "auto":
        return read_install_config(), False
    if selection == "config":
        print(
            "Файл сохраняет выбор PostgreSQL, Kafka, хранилища, сертификатов и балансировщика для следующего запуска мастера.\n"
            "Для первой установки подойдут автоматическая настройка или ввод в мастере.\n"
            "Пути к файлам паролей и сертификатов считаются от каталога JSON.",
            file=sys.stderr,
        )
        return read_install_config(path_field("Путь к файлу настроек на этой машине")), True

    config = {}
    if yes("Использовать существующий PostgreSQL?"):
        pg = {
            "source": "existing",
            "host": ask("Адрес PostgreSQL"),
            "port": number("Порт PostgreSQL", 5432),
            "database": ask("База PostgreSQL", "pam"),
            "username": ask("Пользователь PostgreSQL"),
        }
        password = secret_reference("Пароль PostgreSQL", scratch, optional=True)
        if password is not None:
            pg["password_file"] = password
        schema = ask("Схема PAM в PostgreSQL", optional=True)
        if schema:
            pg["schema"] = schema
        trusted_transport(pg, "PostgreSQL")
        config["postgresql"] = pg
    if yes("Использовать существующую Kafka?"):
        kafka = {
            "source": "existing",
            "bootstrap_servers": re.split(r"[,\s]+", ask("Адреса брокеров Kafka, хост:порт через запятую")),
            "security_protocol": choose("Протокол Kafka", tuple(
                (protocol, protocol) for protocol in ("PLAINTEXT", "SSL", "SASL_SSL", "SASL_PLAINTEXT")
            )),
        }
        if kafka["security_protocol"].startswith("SASL"):
            kafka["mechanism"] = choose("Механизм SASL", tuple(
                (mechanism, mechanism) for mechanism in ("SCRAM-SHA-512", "SCRAM-SHA-256", "PLAIN")
            ))
            kafka["username"] = ask("Пользователь Kafka")
            kafka["password_file"] = secret_reference("Пароль Kafka", scratch)
        if kafka["security_protocol"].endswith("SSL"):
            trusted_transport(kafka, "Kafka")
        config["kafka"] = kafka
    if yes("Использовать существующее S3-хранилище?"):
        storage = {
            "source": "existing",
            "endpoint": ask("HTTP(S)-адрес S3"),
            "bucket": ask("Имя бакета"),
            "access_key": ask("Идентификатор ключа доступа S3"),
            "secret_key_file": secret_reference("Секретный ключ S3", scratch),
        }
        trusted_transport(storage, "S3", with_client=False)
        config["storage"] = storage
    if yes("Использовать свой PEM-сертификат портала?"):
        config["tls"] = {
            "source": "provided",
            "certificate": str(path_field("Файл сертификата или полной цепочки")),
            "private_key": str(path_field("Файл приватного ключа портала")),
        }
    if mode == "aio" and yes("Включить внутренний HTTPS Keycloak с CA PAM?"):
        config.setdefault("tls", {})["keycloak_backend"] = True
    if mode == "aio" and yes("Включить TLS на канале gRPC Control?"):
        config.setdefault("tls", {})["control_grpc"] = True
    if yes("Использовать балансировщик, настроенный на площадке?"):
        balance = {"source": "existing", "address": ask("IPv4-адрес или VIP балансировщика")}
        trusted_transport(balance, "балансировщика", with_client=False)
        config["load_balancer"] = balance
    return validate_install_config(config, Path.cwd()), True


def get_service_config(path, scratch, mode):
    if path is not None:
        return read_install_config(path), True
    while True:
        try:
            return select_services(scratch, mode)
        except (OSError, ValueError) as error:
            print(f"Параметры не прошли проверку. {error}", file=sys.stderr)
            if not yes("Ввести параметры заново?"):
                raise


def show_plan(plan, config=None):
    if plan.get("operation") == "upgrade":
        print(
            f"\nПодготовка обновления {plan['mode'].upper()} · {plan['installed_release']} → {plan['target_release']}",
            file=sys.stderr,
        )
    else:
        print(f"\nПлан {plan['mode'].upper()} · полный профиль", file=sys.stderr)
    for service, settings in plan["services"].items():
        address = settings.get("endpoint", "")
        if isinstance(address, list):
            address = ", ".join(address)
        extra = ""
        if config and settings["source"] == "existing":
            extra = config[service].get("database") or config[service].get("bucket", "")
        if config and service == "tls" and settings["source"] == "provided":
            extra = Path(config[service]["certificate"]).name
        details = "".join(f" · {value}" for value in (address, extra, settings.get("transport")) if value)
        print(f"  {SERVICE_LABELS[service]} — {SOURCE_LABELS[settings['source']]}{details}", file=sys.stderr)
        if settings.get("checks"):
            print(f"    Перед запуском: {', '.join(settings['checks'])}", file=sys.stderr)
    for limitation in plan["activation_pending"]:
        print(f"  {limitation}", file=sys.stderr)


def collect_target(mode, bundle, check_only, config):
    values = SimpleNamespace(bundle=bundle, check_only=check_only)
    if mode == "aio":
        values.domain = ask("DNS-имя портала PAM")
        values.host = ask("Адрес ВМ AIO")
        values.port = number("Порт SSH", 22)
        values.directory = ask("Новый каталог установки на ВМ")
        values.credentials_out = path_field("Файл для начальных учётных данных", "pam-admin.json")
        values.profile = PROFILES[0]
    else:
        values.output = path_field("Новый каталог HA на управляющей машине", "./pam-ha-check" if check_only else "./pam-ha")
        values.site = None
        hidden = {key for key, section in BUNDLED_FIELDS.items() if config[section]["source"] == "existing"}
        for key, (label, default) in FIELDS.items():
            if key in hidden:
                continue
            optional = key in ("ha_events", "ha_ssh_workers", "ha_rdp_workers")
            if key == "ha_events" and config["kafka"]["source"] == "existing":
                label = EXTERNAL_EVENTS_LABEL
            if optional:
                label += ". " + PLACEMENT_HINT
            if key == "ha_registry":
                optional = True
                label += ". " + REGISTRY_HINT
            setattr(values, key, ask(label, default or None, optional=optional))
        if sys.stdin.isatty() and yes("Задать свои пароли сервисов HA? По умолчанию мастер генерирует их"):
            values.ha_secrets = {}
            for key, label in SECRET_FIELDS.items():
                if key in hidden:
                    continue
                value = getpass.getpass(label + " (Enter — сгенерировать): ", stream=sys.stderr)
                if value:
                    values.ha_secrets[key] = value
        site_model(vars(values), config)
    if not check_only:
        values.user = ask("SSH-логин")
        authentication = choose("Способ входа по SSH", (("key", "Приватный SSH-ключ"), ("password", "Пароль")))
        if authentication == "key":
            values.identity = path_field("Путь к приватному SSH-ключу")
        else:
            if not sys.stdin.isatty():
                raise ValueError("Для скрытого ввода нужен терминал. В командном сценарии используйте --password-file.")
            values.ssh_password = getpass.getpass("Пароль SSH: ", stream=sys.stderr)
        print(
            "known_hosts хранит доверенные ключи серверов. SSH сверяет их при подключении по ключу и по паролю.",
            file=sys.stderr,
        )
        if mode == "ha" and choose("Доверенные ключи серверов", (
            ("file", "Использовать known_hosts"), ("pins", "Ввести проверенные SSH-отпечатки узлов")
        )) == "pins":
            inventory, _, _ = site_model(vars(values), config)
            def remote_addresses(group):
                for host in group.get("hosts", {}).values():
                    if host.get("ansible_connection") != "local":
                        yield host["ansible_host"]
                for child in group.get("children", {}).values():
                    yield from remote_addresses(child)
            values.ha_fingerprints = "\n".join(
                f"{host} {ask('Проверенный SHA256-отпечаток ' + host)}"
                for host in sorted(set(remote_addresses(inventory["all"]))))
        else:
            values.known_hosts = path_field("Файл доверенных ключей SSH-серверов", "~/.ssh/known_hosts")
    return values


def pick_kit(args):
    kits, notes = discover(catalog_dir(args.dist_dir))
    for note in notes:
        print(note, file=sys.stderr)
    requested = args.mode or ("ha" if args.check_only else None)
    options = []
    for kit in kits:
        for mode in variants(kit):
            if requested and requested != mode:
                continue
            label = f"PAM {kit.version} · {LABELS[mode]} · {kit.files}"
            if kit.problem:
                print(f"{label} · {kit.problem}", file=sys.stderr)
            else:
                options.append(((kit, mode), label))
    if not options:
        raise ValueError("Нет готовых комплектов для этого режима. Проверьте --dist-dir или укажите архив.")
    kit, mode = options[0][0] if len(options) == 1 else choose("Версия и вариант установки", options)
    print(f"PAM {kit.version} · {LABELS[mode]} · {kit.files}", file=sys.stderr)
    args.bundle, args.mode, args.companion = kit.archive, mode, kit.companion
    return kit.verify()


def run_wizard(args, parser):
    if args.retry_from:
        if not args.bundle:
            raise ValueError("Для продолжения укажите архив исходной установки")
        if args.mode not in (None, "local") or any((args.plan_only, args.check_only, args.config, args.pam_port,
                                                   args.from_version, args.operation)):
            raise ValueError("--retry-from продолжает локальный стенд с его сохранёнными параметрами")
        trial = Trial(args.bundle.resolve(strict=True), 8443, retry_from=args.retry_from.resolve(strict=True),
                      on_status=lambda message: print(message, file=sys.stderr))
        trial.continue_local()
        if trial.state["phase"] != "ready":
            raise ValueError(trial.state["message"])
        return {"portal": trial.state["portal"], "credentials_file": str(trial.root / "credentials.json")}
    release = inspect_bundle(args.bundle) if args.bundle else pick_kit(args)
    operation = args.operation or "install"
    if operation == "install" and args.from_version is not None:
        raise ValueError("--from-version используется с --operation upgrade")
    options = (
        ("aio", "AIO на Linux-ВМ по SSH"), ("ha", "HA-кластер (экспериментально)"), ("local", "AIO на локальном Docker Desktop"),
    )
    mode = args.mode or choose("Топология", tuple(item for item in options
                   if ("aio" if item[0] == "local" else item[0]) in release["modes"]))
    if ("aio" if mode == "local" else mode) not in release["modes"]:
        raise ValueError(f"В дистрибутиве отсутствует режим {mode.upper()}")
    if operation == "upgrade":
        if args.check_only or args.pam_port is not None:
            raise ValueError("--check-only и --pam-port относятся к новой установке")
        installed_release = args.from_version or ask("Текущая версия PAM")
        path = args.config
        if path is None and sys.stdin.isatty():
            path = path_field("Путь к сохранённому JSON с настройками инфраструктуры", optional=True)
        config = read_install_config(path) if path is not None else None
        plan = upgrade_plan(mode, installed_release, release["release"], config)
        show_plan(plan)
        return {**plan, "state": "blocked"}
    if args.check_only and mode != "ha":
        raise ValueError("--check-only доступен для HA. Для любого режима можно использовать --plan-only")
    if args.pam_port is not None and mode != "local":
        raise ValueError("--pam-port доступен для локального AIO")
    print(f"Дистрибутив PAM {release['release']}", file=sys.stderr)
    with tempfile.TemporaryDirectory(prefix="pam-terminal-") as scratch:
        config, custom = get_service_config(args.config, scratch, mode)
        return review_and_run(args, parser, release, mode, config, custom)


def choose_storage(custom):
    values = {}
    if custom and sys.stdin.isatty():
        print("\nСохранение конфигурации после установки", file=sys.stderr)
        if choose("Файл настроек", (
            ("save", "Сохранить на диск вместе с указанными файлами паролей и сертификатов"),
            ("skip", "Пропустить сохранение на диск"),
        )) == "save":
            values["directory"] = str(path_field("Папка для защищённой копии на машине мастера", "."))
        values["vault"] = yes("Сохранить настройки конфигурации во встроенном Vault для дальнейших обновлений?")
    return storage_options(values)


def review_and_run(args, parser, release, mode, config, custom):
    plan = wizard_plan(mode, config, args.check_only)
    show_plan(plan, config)
    if args.plan_only or plan["activation_pending"]:
        return {"release": release["release"], "state": "planned", **plan}

    if mode == "local":
        return run_local(args, release, config, plan, custom)

    target = collect_target(mode, args.bundle, args.check_only, config)
    target.companion = getattr(args, "companion", None)
    if mode == "aio":
        validate_portal_domain(target.domain)
        validate_host_options(parser, target)
        destination = f"{target.host}:{target.port} · {target.directory}"
        print(f"Портал PAM · {target.domain}", file=sys.stderr)
    else:
        validate_ha_target(target)
        destination = str(target.output)
        print(f"Портал PAM · {target.ha_domain}\nОсновные узлы · {target.ha_main}", file=sys.stderr)
        for label, key in (("SSH-воркеры", "ha_ssh_workers"), ("RDP-воркеры", "ha_rdp_workers")):
            print(f"{label} · {getattr(target, key, '') or 'на основных узлах'}", file=sys.stderr)
    storage = choose_storage(custom and not args.check_only)
    operation = "Проверить поставку и плейбуки HA без сети" if args.check_only else f"Запустить установку {mode.upper()}"
    if not yes(f"{operation} · {destination}?"):
        return {"release": release["release"], "state": "cancelled", **plan}
    def progress(percent, message):
        print(f"{percent}% · {message}", file=sys.stderr)
    installer = install_aio if mode == "aio" else install_ha
    result = installer(target, config, storage, progress)
    progress(100, "Готово")
    return result


def run_local(args, release, config, plan, custom):
    default_port = free_local_port(8443) if args.pam_port is None else args.pam_port
    pam_port = number("HTTPS-порт портала", default_port) if args.pam_port is None else port(args.pam_port, "Порт портала")
    pam_port = free_local_port(pam_port, exact=True)
    storage = choose_storage(custom)
    if not yes(f"Запустить локальный стенд AIO · порт {pam_port}?"):
        return {"release": release["release"], "state": "cancelled", **plan}
    trial = Trial(args.bundle.resolve(strict=True), pam_port, on_status=lambda message: print(message, file=sys.stderr))
    print(f"Каталог для сбора логов и удаления: {trial.root / 'deployment'}", file=sys.stderr)
    trial.install(config, storage)
    if trial.state["phase"] != "ready":
        print("Для новой установки запустите wizard ещё раз.", file=sys.stderr)
        if trial.state["can_continue"]:
            print(f"Для продолжения добавьте --retry-from {trial.root}", file=sys.stderr)
        raise ValueError(trial.state["message"])
    return {
        "release": release["release"],
        "state": "ready",
        "worker_ports": trial.state.get("worker_ports"),
        "portal": trial.state["portal"],
        "credentials_file": str(trial.root / "credentials.json"),
        **{key: trial.state[key] for key in ("configuration_file", "vault_configuration", "configuration_warnings")
           if key in trial.state},
    }
