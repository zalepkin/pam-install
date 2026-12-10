"""Build the inventory expected by the PAM 2.7 HA roles from wizard fields."""
import ipaddress
import json
import re
import secrets

from aio import validate_portal_domain

# Shared by CLI, terminal and web forms.
FIELDS = {
    "ha_domain": ("DNS-имя портала PAM", ""),
    "ha_main": ("IPv4 основных узлов PAM через запятую (минимум два)", ""),
    "ha_lb": ("IPv4 выделенного узла HAProxy (для встроенного балансировщика)", ""),
    "ha_pg": ("IPv4 узла PostgreSQL (для встроенной БД)", ""),
    "ha_nfs": ("IPv4 узла NFS (для встроенного хранилища)", ""),
    "ha_events": ("ВМ для установки брокеров Kafka и коннекторов Debezium (IPv4 через запятую)", ""),
    "ha_ssh_workers": ("ВМ для установки SSH-воркеров (IPv4 через запятую)", ""),
    "ha_rdp_workers": ("ВМ для установки RDP-воркеров (IPv4 через запятую)", ""),
    "ha_port": ("Порт SSH для узлов", "22"),
    "ha_registry": ("Реестр образов HA (например, registry.corp:5000/pam)", ""),
    "ha_home": ("Каталог PAM на узлах", "/opt/bizone"),
}

EXTERNAL_EVENTS_LABEL = "ВМ для установки коннекторов Debezium (IPv4 через запятую)"
PLACEMENT_HINT = "Оставьте пустым для установки на всех основных узлах PAM."
BUNDLED_FIELDS = {
    "ha_pg": "postgresql", "ha_nfs": "storage", "ha_lb": "load_balancer",
    "pam_db_user_passwd": "postgresql", "vault_pg_passwd": "postgresql",
    "keycloak_pg_pass": "postgresql", "temporal_pg_passwd": "postgresql",
    "postgres_debezium_replica_user_passwd": "postgresql", "postgres_replica_user_passwd": "postgresql",
    "s3_passwd": "storage", "kafka_controller_passwd": "kafka", "keepalived_peers_auth_pass": "load_balancer",
}

# These values are consumed by vendor templates in URLs, shell and service
# configuration. Generate independent, unambiguous values unless supplied.
SECRET_FIELDS = {
    "pam_db_user_passwd": "Пользователь БД PAM",
    "postgres_replica_user_passwd": "Репликация PostgreSQL",
    "postgres_debezium_replica_user_passwd": "Репликация Debezium",
    "keycloak_admin_pass": "Администратор Keycloak",
    "keycloak_pg_pass": "База Keycloak",
    "s3_passwd": "Встроенные настройки S3",
    "pam_web_api_integration_client_passwd": "Клиент интеграции Web API",
    "pam_client_web_api_secret": "Клиент Web API",
    "pam_control_client_passwd": "Клиент Control",
    "pam_control_mfa_client_passwd": "Клиент MFA",
    "keepalived_peers_auth_pass": "Keepalived",
    "debezium_rest_keystore_passwd": "Хранилище ключей Debezium",
    "kafka_controller_passwd": "Контроллер Kafka",
    "temporal_pg_passwd": "База Temporal",
    "vault_pg_passwd": "База Vault",
}


def addresses(value, label):
    values = re.split(r"[,\s]+", value.strip()) if value.strip() else []
    try:
        hosts = [str(ipaddress.IPv4Address(item)) for item in values]
    except ipaddress.AddressValueError:
        raise ValueError(f"{label}: укажите IPv4-адрес") from None
    if len(set(hosts)) != len(hosts):
        raise ValueError(f"{label}: адреса повторяются")
    return hosts


REGISTRY_HINT = "Для штатного запуска оставьте пустым. Если образ rsyslog_kafka хранится во внутреннем Docker-реестре, укажите его адрес и путь проекта."


def registry_prefix(value):
    if value is not None and not isinstance(value, str):
        raise ValueError("Адрес реестра HA должен быть строкой")
    value = (value or "").strip().removesuffix("/")
    if not value:
        return ""
    host, _, namespace = value.partition("/")
    match = re.fullmatch(r"([a-z0-9]+(?:[.-][a-z0-9]+)*)(?::([0-9]{1,5}))?", host)
    if (not match or not ("." in host or ":" in host or host == "localhost")
            or match[2] and not 1 <= int(match[2]) <= 65535
            or namespace and not re.fullmatch(r"[a-z0-9]+(?:[._/-][a-z0-9]+)*", namespace)):
        raise ValueError("Укажите DNS-имя реестра с доменом или адрес с портом, без https:// и данных входа")
    return value


def site_model(values, config):
    fields = {}
    for key, (label, default) in FIELDS.items():
        value = values.get(key, default)
        if not isinstance(value, str):
            raise ValueError(f"{label}: требуется текст")
        fields[key] = value.strip()
    registry_prefix(fields["ha_registry"])
    domain = fields["ha_domain"]
    validate_portal_domain(domain)
    if domain.replace(".", "").isdigit():
        raise ValueError("Для портала укажите DNS-имя")
    port = fields["ha_port"]
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ValueError("Порт SSH должен быть от 1 до 65535")
    home = fields["ha_home"]
    if not re.fullmatch(r"(/[a-zA-Z0-9_.-]+)+", home) or {".", ".."}.intersection(home.split("/")):
        raise ValueError("Укажите абсолютный каталог PAM без пробелов и переходов")
    main, events, ssh, rdp = (addresses(fields[key], FIELDS[key][0]) for key in
                              ("ha_main", "ha_events", "ha_ssh_workers", "ha_rdp_workers"))
    if len(main) < 2:
        raise ValueError("Для HA нужны минимум два основных узла")
    if bool(ssh) != bool(rdp) or set(main).intersection(ssh + rdp):
        raise ValueError("Оставьте оба списка воркеров пустыми или укажите выделенные узлы для обоих")
    events = events or main
    bundled_kafka = config["kafka"]["source"] == "bundled"
    if bundled_kafka and len(events) == 2:
        raise ValueError("Для встроенной Kafka укажите один брокер или минимум три")
    groups = {}
    aliases = {}

    def add(group, hosts):
        members = {}
        for index, address in enumerate(hosts, 1):
            alias = aliases.setdefault(address, group.replace("_", "-") + f"-{index:02}")
            members[alias] = {"ansible_host": address, "ansible_port": int(port)}
        groups[group] = {"hosts": members}
        return list(members.values())

    # pg-single and the NFS mount unit use literal inventory aliases.
    for field, section, group in (("ha_pg", "postgresql", "pam_postgresql"),
                                  ("ha_nfs", "storage", "pam_nfs"),
                                  ("ha_lb", "load_balancer", "pam_external_lb")):
        if config[section]["source"] == "bundled":
            hosts = addresses(fields[field], FIELDS[field][0])
            if len(hosts) != 1:
                raise ValueError(FIELDS[field][0])
            if hosts[0] in aliases:
                raise ValueError("Для встроенных PostgreSQL, NFS и HAProxy укажите отдельные адреса")
            add(group, hosts)
    balance = config["load_balancer"].get("address") or fields["ha_lb"]
    if config["load_balancer"]["source"] == "bundled" and balance in main + ssh + rdp:
        raise ValueError("Штатному внешнему HAProxy нужен отдельный от PAM и воркеров адрес")
    add("pam_main", main)
    for group, hosts in (("pam_worker_ssh", ssh or main), ("pam_worker_rdp", rdp or main)):
        for i, host in enumerate(add(group, hosts), 1):
            host[group[4:] + "_fqdn"] = f"{group[4:].replace('_', '-')}-{i:02}.{domain}"
    event_group = "pam_kafka" if bundled_kafka else "pam_debezium"
    for i, host in enumerate(add(event_group, events), 1):
        host.update(kafka_controller_node_id=i, kafka_hostname=f"kafka-{i:02}",
                    debezium_hostname=f"debezium-connector-{i:02}", event_sender_hostname=f"event-sender-{i:02}")

    def children(*names):
        return {"children": {name: {} for name in names}}

    for group in ("pam_temporal", "pam_event_sender", "pam_rsyslog"):
        groups[group] = children("pam_main")
    if bundled_kafka:
        groups["pam_debezium"] = children("pam_kafka")
        groups["pam_kafka_env"] = children("pam_kafka")
    env = [name for name in ("pam_external_lb", "pam_main", "pam_worker_ssh", "pam_worker_rdp", "pam_temporal") if name in groups]
    groups["pam_enviroment"] = {"children": {name: groups.pop(name) for name in env}}
    groups["pam_cert_issuer"] = {"hosts": {"pam-cert-issuer-01": {
        "ansible_host": "localhost", "ansible_connection": "local", "ansible_python_interpreter": "python3"}}}
    inventory = {"all": {"vars": {"ansible_python_interpreter": "/usr/bin/python3"},
                         "children": {"pam": {"children": groups}}}}
    supplied = values.get("ha_secrets", {})
    if not isinstance(supplied, dict) or set(supplied) - SECRET_FIELDS.keys():
        raise ValueError("Неизвестные пароли сервисов HA")
    for name, value in supplied.items():
        if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9._~-]+", value):
            raise ValueError(f"{SECRET_FIELDS[name]}: шаблоны 2.7 поддерживают буквы A–Z, цифры и . _ ~ -")
    return inventory, supplied, {"pam_domain_name": domain, "lb_extarnal_pam": balance, "pam_home_dir": home, "proxy_env": {}}


def write_site(environment, model):
    inventory, supplied, variables = model
    root = environment / "inventory"
    (root / "inventory.yml").write_text(json.dumps(inventory, indent=2))
    settings = root / "group_vars/all"
    for filename in ("00-all.yml", "01_sensetive.yml"):
        path = settings / filename
        source = path.read_text()
        # The stock internal Keycloak keystore has a fixed password. Only
        # site-specific example credentials in this release are randomized.
        for name in SECRET_FIELDS:
            if re.search(rf"(?m)^{name}:", source):
                password = supplied.get(name) or secrets.token_hex(4 if name == "keepalived_peers_auth_pass" else 24)
                source = re.sub(rf"(?m)^{name}:.*$", f'{name}: "{password}"', source)
        if filename == "00-all.yml":
            for name, value in variables.items():
                source, count = re.subn(rf"(?m)^{name}:.*$", f"{name}: {json.dumps(value)}", source)
                if count != 1:
                    raise ValueError(f"В поставке не найдена однозначная настройка {name}")
        path.chmod(0o600)
        path.write_text(source)
    certs = root / "group_vars/pam_cert_issuer/pam_cert_issuer.yml"
    certs.write_text(certs.read_text().replace("hostvars['pam-external-lb-01'].ansible_host", "lb_extarnal_pam"))
