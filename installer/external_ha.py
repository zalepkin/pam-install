"""Integrate site-owned services into the bundled HA deployment."""
import json
import re
import textwrap
from urllib.parse import quote

from external_services import (S3_CHECK, SYSTEM_CA_DIRS, TLS_DIR, existing, kafka_connect_tls, kafka_tls_client_file, postgres_check,
                               s3_values, secret, update)

POSTGRES_IMAGE = "localhost/postgres:latest"
S3_IMAGE = "localhost/minio_mc:latest"


def write_playbook(path, name, tasks):
    with path.open("x", encoding="utf-8") as output:
        json.dump([{"name": name, "hosts": "pam_main", "gather_facts": False,
                    "become": True, "tasks": tasks}], output, ensure_ascii=False, indent=2)
    path.chmod(0o600)


def postgres_task(name, database, sql):
    return {"name": name, "run_once": True, "no_log": True, "environment": {
        "PGPASSWORD": "{{ pam_db_user_passwd }}",
    }, "ansible.builtin.command": {
        "argv": ["docker", "run", "--rm", "-i", "--network", "host", "--pull", "never",
                 "-e", "PGPASSWORD", "-e", "PGCONNECT_TIMEOUT=10", POSTGRES_IMAGE,
                 "psql", "-X", "-v", "ON_ERROR_STOP=1", "-h", "{{ pam_db_host }}",
                 "-p", "{{ pam_db_port }}", "-U", "{{ pam_db_user }}", "-d", database],
        "stdin": sql, "expand_argument_vars": False,
    }}


def stock_queries(path):
    statements = re.findall(r"(?m)^        query: \|\n((?: {10,}[^\n]*\n|\n)+)", path.read_text())
    if not statements:
        raise ValueError(f"HA: не найдены штатные запросы PostgreSQL в {path.name}")
    return [textwrap.dedent(sql) for sql in statements]


HA_TRUST_DIR = "/etc/pam-installer/trust"


def trust_mount(name):
    return f"{HA_TRUST_DIR}/{name}-ca.pem:{TLS_DIR}/{name}/{name}-ca.pem:ro"


def attach_trust(text, name):
    mount = trust_mount(name)
    if "dg_mountpoints:\n" in text:
        return text.replace("dg_mountpoints:\n", f'dg_mountpoints:\n  - "{mount}"\n', 1)
    if "kc_dg_mountpoints: | " in text:
        return text.replace("kc_dg_mountpoints: | \n", f'kc_dg_mountpoints: | \n  "{mount}"\n', 1)
    raise ValueError(f"HA: отсутствует список томов для CA {name}")


def configure_postgres_tls(tree, vars_dir, tasks):
    target = f"{TLS_DIR}/postgresql/postgresql-ca.pem"
    mount = trust_mount("postgresql")
    for task in tasks:
        task["environment"].update(PGSSLMODE="verify-full", PGSSLROOTCERT=target)
        args = task["ansible.builtin.command"]["argv"]
        insert = args.index(POSTGRES_IMAGE)
        args[insert:insert] = ["-e", "PGSSLMODE", "-e", "PGSSLROOTCERT", "-v", mount]

    params = f"sslmode=verify-full&sslrootcert={target}"
    for component in ("control", "web_api", "web_auth", "vault", "temporal_server", "debezium"):
        path = vars_dir / f"pam_{component}.yml"
        text = attach_trust(path.read_text(), "postgresql")
        if component == "web_auth":
            text = text.replace("?prepareThreshold=0&sslmode=prefer", f"?prepareThreshold=0&{params}")
            text = text.replace('/{{ keycloak_pg_db }}"', f'/{{{{ keycloak_pg_db }}}}?{params}&prepareThreshold=0"')
        elif component == "debezium":
            text = text.replace('"database.sslmode": "prefer"', '"database.sslmode": "verify-full"')
            text = re.sub(r'("database.sslrootcert": )"[^"]+"', rf'\g<1>"{target}"', text)
        elif component == "temporal_server":
            text = re.sub(r"(?m)^( +)tls:\n\1  enabled: false[ \t]*$", lambda match:
                          f'{match[1]}tls:\n{match[1]}  enabled: true\n'
                          f'{match[1]}  caFile: "{target}"\n{match[1]}  enableHostVerification: true', text)
        else:
            text = text.replace("sslmode=prefer", params)
        path.write_text(text)

    migrations = tree / "plays/migrations-apply.yml"
    update(migrations, lambda text: text.replace("docker run --rm --network host", f"docker run --rm --network host -v {mount}")
           .replace("?search_path={{ pam_db_scheme }}", f"?search_path={{{{ pam_db_scheme }}}}&{params}"))
    temporal = tree / "plays/temporal-server.yml"
    update(temporal, lambda text: text.replace("docker run --rm --network host --entrypoint",
                                               f"docker run --rm --network host -v {mount} --entrypoint")
           .replace("      -e SQL_PLUGIN=postgres12", f"      -e SQL_PLUGIN=postgres12\n"
                    f"      -e SQL_TLS=true -e SQL_TLS_CA_FILE={target}"))



def configure_postgres(tree, vars_dir, pg, variables):
    host, port = pg["host"], pg["port"]
    password = secret(pg, "password_file")
    variables.update({
        key: host for key in ("current_pam_db_host", "current_keycloak_pg_host",
                             "current_vault_db_host", "current_temporal_db_host", "pam_db_host",
                             "keycloak_pg_host", "vault_db_host", "temporal_db_host", "postgres_ha_vip")
    })
    variables.update({"pam_db_port": port, "vault_db_port": port, "temporal_db_port": port,
                      "pam_db": pg["database"], "keycloak_pg_db": pg["database"],
                      "pam_db_scheme": "pam", "keycloak_pg_schema": "pam_auth",
                      "postgres_debezium_replica_user": pg["username"],
                      "postgres_debezium_replica_group": pg["username"]})
    for key in ("pam_db_user", "vault_pg_user", "keycloak_pg_user", "temporal_pg_user"):
        variables[key] = pg["username"]
    for key in ("pam_db_user_passwd", "vault_pg_passwd", "keycloak_pg_pass",
                "temporal_pg_passwd", "postgres_debezium_replica_user_passwd"):
        variables[key] = password

    web_auth = vars_dir / "pam_web_auth.yml"
    update(web_auth, lambda text: text.replace("KC_DB_URL_PORT: 5432", 'KC_DB_URL_PORT: "{{ pam_db_port }}"').replace(
        "jdbc:postgresql://{{ keycloak_pg_host }}/", "jdbc:postgresql://{{ keycloak_pg_host }}:{{ pam_db_port }}/"))
    temporal = vars_dir / "pam_temporal_server.yml"
    update(temporal, lambda text: text.replace(
        "password: {{ temporal_pg_passwd }}", "password: {{ temporal_pg_passwd | to_json }}"))
    vault = vars_dir / "pam_vault.yml"
    variables["pam_external_db_url_password"] = quote(password, safe="")
    update(vault, lambda text: text.replace(":{{ vault_pg_passwd }}@", ":{{ pam_external_db_url_password }}@")
           .replace('/{{ vault_pg_db }}"', '/{{ vault_pg_db }}?sslmode=prefer"'))
    for name in ("web-auth", "temporal-server", "migrations-apply"):
        path = tree / "plays" / f"{name}.yml"
        update(path, lambda text: re.sub(r"-e (\w+)=\{\{ ([\w.]+(?:pass|passwd|password)[\w.]*) \}\}",
            r"-e \1={{ \2 | quote }}", text))

    # The release's SQL normally executes under the OS postgres account of
    # pam-postgresql-01. Use the same statements against the site database.
    query = tree / "plays/postgres-query.yml"
    query_tasks = [
        postgres_task(f"Штатный SQL PAM {index}", "{{ pam_db }}", sql.replace(
            "OWNER TO {{ postgres_debezium_replica_group }}",
            'OWNER TO "{{ postgres_debezium_replica_group }}"'))
        for index, sql in enumerate(stock_queries(query), start=1)
    ]

    slots = (vars_dir / "pam_debezium.yml").read_text().count("io.debezium.connector.postgresql.PostgresConnector")
    if not slots:
        raise ValueError("HA: не найдены коннекторы Debezium")
    vault_sql = "\n".join(stock_queries(tree / "plays/postgresql-init.yml"))
    preflight = [
        postgres_task("Проверить PostgreSQL и подготовить схемы PAM", "{{ pam_db }}", postgres_check(slots)),
        postgres_task("Подготовить хранилище и таблицу блокировок Vault", "{{ vault_pg_db }}", vault_sql),
        *[postgres_task("Проверить базу Temporal", "{{ " + key + " }}",
                        "SELECT 1 / CASE WHEN has_schema_privilege(current_user, 'public', 'CREATE') THEN 1 ELSE 0 END;")
          for key in ("temporal_main_db", "temporal_visibility_db")],
    ]

    if "ca_certificate" in pg:
        configure_postgres_tls(tree, vars_dir, preflight + query_tasks)
    query.unlink()
    write_playbook(query, "Подготовить таблицы PAM для внешнего PostgreSQL", query_tasks)
    return preflight


def configure_connector_deployment(tree, vars_dir):
    events = tree / "plays/events.yml"
    text = events.read_text()
    body = "item.config | community.general.json_query('config')"
    wait = 'until: connector_status.json.connector.state == "RUNNING"'
    if body not in text or wait not in text:
        raise ValueError("HA: не найден штатный сценарий настройки коннекторов Debezium")
    text = text.replace(body, "((item.config | from_json) if item.config is string else item.config).config", 1)
    text = text.replace(
        '    ignore_errors: true\n    loop: "{{ debezium_connectors_configs }}"',
        '    no_log: true\n    loop: "{{ debezium_connectors_configs }}"',
        1,
    )
    text = text.replace(wait, """until: >
      connector_status.json.connector.state == "RUNNING" and
      (connector_status.json.tasks | length > 0) and
      (connector_status.json.tasks | rejectattr('state', 'equalto', 'RUNNING') | list | length == 0)""", 1)
    events.write_text(text)
    debezium = vars_dir / "pam_debezium.yml"
    update(debezium, lambda text: text.replace('"database.port": "5432"', '"database.port": "{{ pam_db_port }}"')
           .replace('"{{ postgres_debezium_replica_user_passwd }}"',
                    '{{ postgres_debezium_replica_user_passwd | to_json }}'))


def configure_kafka_tls(vars_dir):
    target = f"{TLS_DIR}/kafka/kafka-ca.pem"

    connect = vars_dir / "pam_debezium.yml"
    text = attach_trust(connect.read_text(), "kafka")
    text = re.sub(r"(?m)^  CONNECT_(?:(?:CONSUMER|PRODUCER|ADMIN)_)?(?:SSL_\w+|SECURITY_PROTOCOL):.*\n", "", text)
    env = "".join(f'  {key}: "{value}"\n' for key, value in kafka_connect_tls(target).items())
    connect.write_text(text.replace("dg_env:\n", "dg_env:\n" + env, 1))

    sender = vars_dir / "pam_event_sender.yml"
    text = attach_trust(sender.read_text(), "kafka")
    text = re.sub(r"(?m)^  KAFKA_PAM_(?:READER|WRITER)_CONNECTION_TLS_(?:CLIENT_KEY|CLIENT_CERT):.*\n", "", text)
    text = re.sub(r"(KAFKA_PAM_(?:READER|WRITER)_CONNECTION_ENABLE_TLS: )false",
                  r"\g<1>true", text)
    text = re.sub(r"(?m)^(  KAFKA_PAM_(?:READER|WRITER)_CONNECTION_TLS_CA_CERT: ).*$",
                  rf"\g<1>{target}", text)
    sender.write_text(text)

    rsyslog = vars_dir / "pam_rsyslog.yml"
    text = attach_trust(rsyslog.read_text(), "kafka")
    text = re.sub(r'(?m)^ +"ssl\.(?:certificate|key)\.location=.*\n', "", text)
    text = re.sub(r'("ssl.ca.location=)[^"]+', rf"\g<1>{target}", text)
    rsyslog.write_text(text.replace("security.protocol=PLAINTEXT", "security.protocol=SSL"))



def configure_kafka(tree, vars_dir, kafka):
    brokers = kafka["bootstrap_servers"]
    csv = ",".join(brokers)
    events = tree / "plays/events.yml"
    text = events.read_text()
    start = text.index("- name: Install docker service")
    # Keep PostgreSQL host discovery and TLS settings for the surviving deployments.
    broker_start = re.search(r"(?m)^- name: Deploy PAM kafka service\n  hosts: pam_kafka\n", text)
    if broker_start is None:
        raise ValueError("HA: не найден штатный этап установки Kafka")
    broker_end = text.index("############################## DEBEZIUM", broker_start.end())
    text = text[:broker_start.start()] + text[broker_end:]
    text = text[:start] + text[text.index("############################## Set PG host"):]
    text = text.replace("  hosts: pam_kafka\n", "  hosts: pam_debezium\n")
    text = text.replace("groups['pam_kafka']", "groups['pam_debezium']")
    events.write_text(text)
    connect = vars_dir / "pam_debezium.yml"
    update(connect, lambda text: re.sub(r"(?m)^    \{% for controller_hostname in groups.pam_kafka .*\n",
                                      f"    {csv}\n", text)
           .replace("groups['pam_kafka']", "groups['pam_debezium']")
           .replace("hostvars[host].kafka_hostname", "hostvars[host].debezium_hostname")
           .replace('CONNECT_SECURITY_PROTOCOL: SSL', 'CONNECT_SECURITY_PROTOCOL: PLAINTEXT')
           .replace('CONNECT_CONSUMER_SECURITY_PROTOCOL: SSL', 'CONNECT_CONSUMER_SECURITY_PROTOCOL: PLAINTEXT')
           .replace('CONNECT_PRODUCER_SECURITY_PROTOCOL: SSL', 'CONNECT_PRODUCER_SECURITY_PROTOCOL: PLAINTEXT')
           )
    update(connect, lambda text: re.sub(
        r'("database.history.kafka.bootstrap.servers": )"[^"\n]+"',
        lambda match: match[1] + json.dumps(csv), text))
    sender = vars_dir / "pam_event_sender.yml"
    update(sender, lambda text: re.sub(r"(?m)^    \{% for controller_hostname in groups.pam_kafka .*\n",
                                     "    " + ";".join(brokers) + "\n", text)
           .replace("groups['pam_kafka']", "groups['pam_debezium']")
           .replace("hostvars[host].kafka_hostname", "hostvars[host].debezium_hostname")
           .replace("KAFKA_PAM_READER_CONNECTION_ENABLE_TLS: true", "KAFKA_PAM_READER_CONNECTION_ENABLE_TLS: false")
           .replace("KAFKA_PAM_WRITER_CONNECTION_ENABLE_TLS: true", "KAFKA_PAM_WRITER_CONNECTION_ENABLE_TLS: false"))
    rsyslog = vars_dir / "pam_rsyslog.yml"
    update(rsyslog, lambda text: re.sub(r'broker=\["\{% for controller_hostname .*?%\}"\]',
                                      "broker=" + json.dumps(brokers), text)
           .replace("security.protocol=SSL", "security.protocol=PLAINTEXT"))
    ca = vars_dir.parent / "inventory/group_vars/pam_cert_issuer/pam_cert_issuer.yml"
    update(ca, lambda text: text.replace("groups['pam_kafka']", "groups['pam_debezium']")
           .replace("hostvars[host].kafka_hostname", "hostvars[host].debezium_hostname"))
    # Reuse the stock topic list with its HA partition and replication settings.
    kafka_settings = (vars_dir / "pam_kafka_controller.yml").read_text()
    topic_list = kafka_settings[kafka_settings.index("\nkafka_topics_list:"):]
    (vars_dir / "pam_external_kafka_topics.yml").write_text(
        "\nkafka_replication_factor: 3\nkafka_partitions: 3\n" + topic_list)
    play = {
        "name": "Проверить внешнюю Kafka и создать топики PAM", "hosts": "pam_debezium",
        "gather_facts": False, "become": True, "vars_files": [
            "{{ inventory_dir }}/../service_vars/pam_external_kafka_topics.yml"],
        "tasks": [{"name": "Создать топик PAM", "run_once": True,
                   "ansible.builtin.command": {"argv": ["docker", "run", "--rm", "--network", "host",
                       "--pull", "never", "--entrypoint", "/opt/bitnami/kafka/bin/kafka-topics.sh",
                       "localhost/bitnami/kafka:{{ kafka_version }}",
                       "--bootstrap-server", csv, "--create", "--if-not-exists", "--topic",
                       "{{ item.name }}", "--partitions", "{{ item.partitions }}",
                       "--replication-factor", "{{ item.replication_factor }}"]},
                   "loop": "{{ kafka_topics_list }}", "loop_control": {"label": "{{ item.name }}"}}],
    }
    if kafka["security_protocol"] == "SSL":
        configure_kafka_tls(vars_dir)
        client_path = f"{TLS_DIR}/kafka/client.properties"
        args = play["tasks"][0]["ansible.builtin.command"]["argv"]
        args[args.index("--entrypoint"):args.index("--entrypoint")] = [
            "-v", trust_mount("kafka"), "-v", f"{HA_TRUST_DIR}/kafka-client.properties:{client_path}:ro"]
        args.extend(["--command-config", client_path])
    (tree / "plays/external-kafka.yml").write_text(json.dumps([play], ensure_ascii=False))


def configure_storage(vars_dir, storage, variables):
    endpoint, tls = s3_values(storage)
    variables.update(s3_host=endpoint, s3_use_ssl=tls, s3_bucket=storage["bucket"],
                     s3_user=storage["access_key"], s3_passwd=secret(storage, "secret_key_file"),
                     pam_external_s3_url=storage["endpoint"])
    ca = storage.get("ca_certificate")
    target = f"{TLS_DIR}/s3/s3-ca.pem"
    common = '''  S3_ACCESS_KEY_ID: "{{ s3_user }}"
  S3_SECRET_ACCESS_KEY: "{{ s3_passwd }}"
  S3_TLS_ENABLED: "{{ s3_use_ssl | lower }}"
'''
    for name in ("pam_audit_log_sender_ssh", "pam_audit_log_sender_rdp", "pam_control", "pam_web_api"):
        path = vars_dir / f"{name}.yml"
        text = path.read_text().replace("STORAGE_BACKEND: filesystem", "STORAGE_BACKEND: s3")
        if name == "pam_control":
            text = text.replace("S3_TLS_SKIP_VERIFY_TLS: true", "S3_TLS_SKIP_VERIFY_TLS: false")
            extra = '''  S3_BUCKET: "{{ s3_bucket }}"
  S3_USE_SSL: "{{ s3_use_ssl | lower }}"
  STORAGE_S3_BUCKET_NAME: "{{ s3_bucket }}"
  SESSIONS_STORAGE_BACKEND: s3
'''
        else:
            extra = common
        if name == "pam_web_api":
            extra += '''  S3_ENDPOINT: "{{ s3_host }}"
  S3_USE_SSL: "{{ s3_use_ssl | lower }}"
  API_MODULES_FILES_STORAGE_BACKEND: s3
  API_MODULES_FILES_STORAGE_S3_BUCKET_NAME: "{{ s3_bucket }}"
  API_CONNECTIONS_FILES_STORAGE_S3_BUCKET: "{{ s3_bucket }}"
'''
        if ca:
            text = attach_trust(text, "s3")
            extra += f'  SSL_CERT_DIR: "{SYSTEM_CA_DIRS}:{target.rsplit("/", 1)[0]}"\n'
        path.write_text(text.replace("dg_env:\n", "dg_env:\n" + extra, 1))
    task = {"name": "Проверить чтение и запись во внешнем S3", "run_once": True, "no_log": True,
            "environment": {"PAM_S3_URL": "{{ pam_external_s3_url }}", "PAM_S3_USER": "{{ s3_user }}",
                            "PAM_S3_PASSWORD": "{{ s3_passwd }}", "PAM_BUCKET": "{{ s3_bucket }}"},
            "ansible.builtin.command": {"expand_argument_vars": False, "argv": ["docker", "run", "--rm", "--network", "host",
                "--pull", "never", "-e", "PAM_S3_URL", "-e", "PAM_S3_USER", "-e", "PAM_S3_PASSWORD",
                "-e", "PAM_BUCKET", "--entrypoint",
                "/bin/sh", S3_IMAGE, "-ec", S3_CHECK]}}

    if ca:
        task["environment"]["PAM_S3_CA"] = target
        task["ansible.builtin.command"]["argv"][3:3] = ["-e", "PAM_S3_CA", "-v", trust_mount("s3")]
    return task


def configure_trust_distribution(tree, config, variables):
    targets = {
        "postgresql": "pam_main:pam_temporal:pam_debezium",
        "kafka": "pam_main:pam_debezium:pam_event_sender",
        "storage": "pam_main:pam_worker_ssh:pam_worker_rdp",
    }
    plays = []
    for key, hosts in targets.items():
        certificate = config[key].get("ca_certificate")
        if not certificate:
            continue
        name = "s3" if key == "storage" else key
        variable = f"pam_external_{name}_ca"
        variables[variable] = certificate.read_text()
        plays.append({"name": f"Установить CA {name}", "hosts": hosts, "gather_facts": False,
                      "become": True, "tasks": [
                          {"name": "Создать каталог доверия PAM", "ansible.builtin.file":
                               {"path": HA_TRUST_DIR, "state": "directory", "mode": "0755"}},
                          {"name": f"Передать CA {name}", "ansible.builtin.copy":
                               {"dest": f"{HA_TRUST_DIR}/{name}-ca.pem", "mode": "0444",
                                "content": "{{ " + variable + " }}"}},
                      ]})
    if config["kafka"].get("security_protocol") == "SSL":
        target = f"{TLS_DIR}/kafka/kafka-ca.pem"
        plays.append({"name": "Установить параметры проверки брокера Kafka",
                      "hosts": targets["kafka"], "gather_facts": False, "become": True,
                      "tasks": [{"name": "Передать конфигурацию Kafka CLI", "ansible.builtin.copy":
                                 {"dest": f"{HA_TRUST_DIR}/kafka-client.properties", "mode": "0444",
                                  "content": kafka_tls_client_file(target)}}]})
    if plays:
        (tree / "plays/external-trust.yml").write_text(json.dumps(plays, ensure_ascii=False, indent=2))



def configure_external_ha(tree, environment, config):
    pg, kafka, storage = (config[key] for key in ("postgresql", "kafka", "storage"))
    balance = config["load_balancer"]
    variables = {"lb_extarnal_pam": balance["address"]} if existing(balance) else {}
    tasks = []
    vars_dir = environment / "service_vars"
    configure_connector_deployment(tree, vars_dir)
    if existing(pg):
        tasks.extend(configure_postgres(tree, vars_dir, pg, variables))
    if existing(kafka):
        configure_kafka(tree, vars_dir, kafka)
    if existing(storage):
        tasks.append(configure_storage(vars_dir, storage, variables))
    if tasks:
        write_playbook(tree / "plays/external-services.yml", "Проверить внешние сервисы PAM", tasks)
    configure_trust_distribution(tree, config, variables)
    if variables:
        path = environment / "external.yml"
        path.touch(mode=0o600, exist_ok=False)
        with path.open("w") as out:
            for field, value in variables.items():
                tag = "!unsafe " if isinstance(value, str) else ""
                out.write(f"{field}: {tag}{json.dumps(value, ensure_ascii=False)}\n")
