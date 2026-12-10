"""Model customer's deployment choices apart from the PAM release."""
import ipaddress
import json
from pathlib import Path
import re
import shutil
import ssl
from urllib.parse import urlsplit

from preflight import valid_host

BUNDLED = {"postgresql": "bundled", "kafka": "bundled", "storage": "bundled", "tls": "generated", "load_balancer": "bundled"}


def config_template():
    return {name: {"source": source} for name, source in BUNDLED.items()}


def option(data, name, default, fields):
    value = data.get(name, {})
    if not isinstance(value, dict) or set(value) - fields - {"source"}:
        raise ValueError(f"{name}: неизвестные поля конфигурации")
    source = value.get("source", default)
    alternative = "provided" if name == "tls" else "existing"
    if source not in (default, alternative):
        raise ValueError(f"{name}.source должен быть {default} или {alternative}")
    common = {"source", "keycloak_backend", "control_grpc"} if name == "tls" else {"source"}
    if source == default and set(value) - common:
        raise ValueError(f"{name}: дополнительные параметры нужны при source={alternative}")
    return dict(value, source=source)


def require_text(data, key, label):
    value = data.get(key)
    if not isinstance(value, str) or not value.strip() or any(ord(char) < 32 for char in value):
        raise ValueError(f"Укажите {label}.{key}")
    return value


def reference(data, key, location, label):
    if key not in data:
        return
    value = require_text(data, key, label)
    path = (location / Path(value).expanduser()).resolve()
    if not path.is_file():
        raise ValueError(f"{label}.{key}: файл не найден")
    data[key] = path


def validate_ca(data, label):
    if "ca_certificate" in data:
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cafile=str(data["ca_certificate"]))
        except ssl.SSLError as error:
            raise ValueError(f"{label}.ca_certificate: ожидается сертификат CA в формате PEM") from error


def certificate_pair(data, location, label, certificate="client_certificate", key="client_key"):
    if (certificate in data) != (key in data):
        raise ValueError(f"{label}: сертификат и приватный ключ указываются вместе")
    for field in ("ca_certificate", certificate, key):
        reference(data, field, location, label)
    validate_ca(data, label)
    if certificate in data:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            # Traefik and the bundled clients expect an unencrypted PEM key.
            context.load_cert_chain(data[certificate], data[key], password=lambda: "")
        except ssl.SSLError as error:
            raise ValueError(f"{label}: не удалось сопоставить сертификат и PEM-ключ") from error


def port(value, label):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError(f"{label}: недопустимый порт")
    return value


def broker_address(value):
    match = re.fullmatch(r"(?:\[([^]]+)\]|([^:]+)):(\d{1,5})", value)
    if match is None or not valid_host(match[1] or match[2]):
        raise ValueError("kafka.bootstrap_servers: нужны адреса брокеров в формате хост:порт")
    port(int(match[3]), "kafka.bootstrap_servers")


def read_install_config(path=None):
    if path is not None:
        try:
            path = path.expanduser().resolve(strict=True)
            data = json.loads(path.read_text())
        except FileNotFoundError as error:
            raise ValueError(f"Файл настроек не найден: {path}") from error
        except (IsADirectoryError, PermissionError) as error:
            raise ValueError(f"Не удалось открыть файл настроек: {path}") from error
        except json.JSONDecodeError as error:
            raise ValueError(f"Проверьте синтаксис JSON в файле настроек, строка {error.lineno}") from error
        location = path.parent
    else:
        data, location = {}, Path.cwd()
    return validate_install_config(data, location)


def validate_install_config(data, location):
    if not isinstance(data, dict) or set(data) - BUNDLED.keys():
        raise ValueError("Допустимые разделы конфигурации: postgresql, kafka, storage, tls, load_balancer")
    pg = option(data, "postgresql", "bundled", {
        "host", "port", "database", "username", "password_file", "schema",
        "ca_certificate", "client_certificate", "client_key",
    })
    kafka = option(data, "kafka", "bundled", {
        "bootstrap_servers", "security_protocol", "mechanism", "username", "password_file",
        "ca_certificate", "client_certificate", "client_key",
    })
    storage = option(data, "storage", "bundled", {
        "endpoint", "bucket", "access_key", "secret_key_file", "ca_certificate",
    })
    tls = option(data, "tls", "generated", {"certificate", "private_key", "keycloak_backend", "control_grpc"})
    for field in ("keycloak_backend", "control_grpc"):
        if type(tls.get(field, False)) is not bool:
            raise ValueError(f"tls.{field}: ожидается true или false")
    balance = option(data, "load_balancer", "bundled", {"address", "ca_certificate"})
    if balance["source"] == "existing":
        address = require_text(balance, "address", "load_balancer")
        try:
            ipaddress.IPv4Address(address)
        except ValueError as error:
            raise ValueError("load_balancer.address: укажите IPv4-адрес или IPv4 VIP") from error
        reference(balance, "ca_certificate", location, "load_balancer")
        validate_ca(balance, "load_balancer")
    if pg["source"] == "existing":
        if not valid_host(require_text(pg, "host", "postgresql")):
            raise ValueError("postgresql.host: укажите DNS-имя или IP-адрес")
        pg["port"] = port(pg.get("port", 5432), "postgresql.port")
        for field in ("database", "username"):
            if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", require_text(pg, field, "postgresql")):
                raise ValueError(f"postgresql.{field}: укажите имя в нижнем регистре с цифрами или подчёркиванием")
        if "schema" in pg:
            require_text(pg, "schema", "postgresql")
        reference(pg, "password_file", location, "postgresql")
        certificate_pair(pg, location, "postgresql")
        if "password_file" not in pg and "client_key" not in pg:
            raise ValueError("Укажите пароль или пару клиентского сертификата и ключа PostgreSQL")
    if kafka["source"] == "existing":
        brokers = kafka.get("bootstrap_servers")
        if not isinstance(brokers, list) or not brokers or not all(isinstance(item, str) for item in brokers):
            raise ValueError("Укажите список kafka.bootstrap_servers")
        for broker in brokers:
            broker_address(broker)
        protocol = require_text(kafka, "security_protocol", "kafka")
        if protocol not in ("PLAINTEXT", "SSL", "SASL_PLAINTEXT", "SASL_SSL"):
            raise ValueError("Некорректный kafka.security_protocol")
        if protocol.startswith("SASL"):
            require_text(kafka, "mechanism", "kafka")
            require_text(kafka, "username", "kafka")
            require_text(kafka, "password_file", "kafka")
        elif set(kafka) & {"mechanism", "username", "password_file"}:
            raise ValueError("Для учётных данных Kafka выберите протокол SASL")
        if not protocol.endswith("SSL") and set(kafka) & {"ca_certificate", "client_certificate", "client_key"}:
            raise ValueError("Для сертификатов Kafka выберите протокол SSL или SASL_SSL")
        reference(kafka, "password_file", location, "kafka")
        certificate_pair(kafka, location, "kafka")
    if tls["source"] == "provided":
        require_text(tls, "certificate", "tls")
        require_text(tls, "private_key", "tls")
        certificate_pair(tls, location, "tls", "certificate", "private_key")
    if storage["source"] == "existing":
        endpoint = urlsplit(require_text(storage, "endpoint", "storage"))
        if (
            endpoint.scheme not in ("http", "https") or not endpoint.hostname
            or not valid_host(endpoint.hostname) or endpoint.username is not None
            or endpoint.path not in ("", "/") or endpoint.query or endpoint.fragment
        ):
            raise ValueError("storage.endpoint: укажите HTTP(S)-адрес S3 без пути и учётных данных")
        if endpoint.port is not None:
            port(endpoint.port, "storage.endpoint")
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", require_text(storage, "bucket", "storage")):
            raise ValueError("storage.bucket: укажите имя бакета S3")
        for field in ("access_key", "secret_key_file"):
            require_text(storage, field, "storage")
        for field in ("secret_key_file", "ca_certificate"):
            reference(storage, field, location, "storage")
        if "ca_certificate" in storage and endpoint.scheme != "https":
            raise ValueError("storage.ca_certificate: укажите HTTPS-адрес S3")
        validate_ca(storage, "storage")
    return {"postgresql": pg, "kafka": kafka, "storage": storage, "tls": tls, "load_balancer": balance}


def installation_plan(mode, config):
    sources = {}
    pending = []
    for name in BUNDLED:
        selected = config[name]
        description = {"source": selected["source"]}
        if selected["source"] == "existing":
            if name == "postgresql":
                description["endpoint"] = f'{selected["host"]}:{selected["port"]}'
                description["transport"] = "TLS verify-full" if "ca_certificate" in selected else "Штатные параметры PostgreSQL"
                description["checks"] = ["доступ к пишущему серверу", "права на схемы PAM", "logical WAL и свободные слоты CDC"]
            elif name == "kafka":
                description["endpoint"] = selected["bootstrap_servers"]
                description["transport"] = selected["security_protocol"]
                description["checks"] = ["доступность брокеров", "создание топиков PAM"]
            elif name == "load_balancer":
                description["endpoint"] = selected["address"]
                description["transport"] = "TLS passthrough"
                description["checks"] = ["HTTPS портала и Keycloak через адрес балансировщика"]
            else:
                description["endpoint"] = selected["endpoint"]
                description["transport"] = urlsplit(selected["endpoint"]).scheme.upper()
                description["checks"] = ["доступ к бакету", "права на чтение и запись"]
        sources[name] = description
    pg, kafka, storage = (config[key] for key in ("postgresql", "kafka", "storage"))
    if pg["source"] == "existing":
        if "password_file" not in pg or "client_certificate" in pg:
            pending.append("Для внешнего PostgreSQL в этой поставке нужен пароль, а клиентский сертификат PostgreSQL пока не поддерживается")
        if pg.get("schema", "pam") != "pam":
            pending.append("Штатные миграции выпуска требуют схему PostgreSQL pam")
        if ":" in pg["host"]:
            pending.append("Для внешнего PostgreSQL в этой поставке нужен DNS или IPv4-адрес")
    if kafka["source"] == "existing":
        protocol = kafka["security_protocol"]
        if protocol.startswith("SASL") or "client_certificate" in kafka:
            pending.append("Внешняя Kafka поддерживает TLS с проверкой брокера. SASL и клиентский сертификат пока не подключаются")
        if protocol == "SSL" and "ca_certificate" not in kafka:
            pending.append("Для внешней Kafka с TLS укажите kafka.ca_certificate")
    if config["tls"].get("keycloak_backend"):
        sources["tls"]["keycloak_backend"] = True
        if mode == "ha":
            pending.append("Для HA используйте штатные HTTPS-адреса Keycloak в inventory")
    if config["tls"].get("control_grpc"):
        sources["tls"]["control_grpc"] = True
        if mode == "ha":
            pending.append("Для HA настройка gRPC TLS зависит от топологии воркеров в штатных плейбуках")
    if mode == "ha" and config["tls"]["source"] == "provided":
        pending.append("Применение своего сертификата портала пока доступно для AIO")
    return {"mode": mode, "profile": "all", "services": sources, "activation_pending": pending}


def wizard_plan(topology, config, check_only=False):
    mode = "aio" if topology == "local" else topology
    plan = installation_plan(mode, config)
    if mode == "ha" and check_only:
        plan["activation_pending"] = installation_plan(
            "ha", {**config, "tls": {"source": "generated"}},
        )["activation_pending"]
    if topology == "local" and config["load_balancer"]["source"] == "existing":
        plan["activation_pending"].append("Внешний балансировщик доступен при установке AIO на ВМ или HA")
    return plan


def upgrade_plan(topology, installed_release, target_release, config=None):
    if not isinstance(installed_release, str) or not re.fullmatch(
        r"[0-9]+\.[0-9]+[a-zA-Z0-9._+-]{0,100}", installed_release.strip(),
    ):
        raise ValueError("Укажите текущую версию PAM, например 2.7.1")
    mode = "aio" if topology == "local" else topology
    return {
        "operation": "upgrade",
        "mode": mode,
        "installed_release": installed_release.strip(),
        "target_release": target_release,
        "services": installation_plan(mode, config)["services"] if config is not None else {},
        "activation_pending": [
            "Для этого дистрибутива нет утверждённого сценария обновления с проверками резервной копии и отката.",
        ],
    }


def use_portal_certificate(tree, tls):
    if tls["source"] == "generated":
        return
    gateway = tree / "volumes/traefik"
    config = gateway / "etc/traefik/dynamic/000-default.yml"
    original = config.read_text()
    old_cert = "/bpam/volumes/certs/traefik_server_cert.pem"
    old_key = "/bpam/volumes/certs/traefik_server_key.pem"
    if old_cert not in original or old_key not in original:
        raise ValueError("В выпуске не найден штатный TLS-конфиг портала")
    custom = gateway / "certs-custom"
    custom.mkdir(exist_ok=True)
    for field, name in (("certificate", "portal.crt"), ("private_key", "portal.key")):
        target = custom / name
        with tls[field].open("rb") as source, target.open("xb") as destination:
            target.chmod(0o600)
            shutil.copyfileobj(source, destination)
    mount = "/bpam/volumes/traefik-certs-custom"
    config.write_text(original.replace(old_cert, f"{mount}/portal.crt").replace(old_key, f"{mount}/portal.key"))
