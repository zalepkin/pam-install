"""Apply external infrastructure settings to the release's Compose files."""
import json
import re
import pkgutil
from urllib.parse import urlencode, urlsplit

from external_services import (S3_CHECK, SYSTEM_CA_DIRS, existing, kafka_connect_tls, kafka_tls_client_file, postgres_check, remove,
                               s3_values, secret, stage_aio_ca, update)

# Temporal renders its own YAML; quote the password at that boundary while
# keeping the value passed to its schema-migration utilities unchanged.
TEMPORAL_ENTRYPOINT = r'''set -eu
template=/etc/temporal/config/config_template.yaml
grep -Fq 'password: "{{ default .Env.POSTGRES_PWD "" }}"' "$template"
patched=$(mktemp)
launcher=$(mktemp)
sed -e 's/password: "{{ default .Env.POSTGRES_PWD "" }}"/password: {{ printf "%q" (default .Env.POSTGRES_PWD "") }}/' \
    -e 's/password: "{{ $visibility_pwd }}"/password: {{ printf "%q" $visibility_pwd }}/' \
    "$template" > "$patched"
sed "s|/etc/temporal/config/config_template.yaml:|$patched:|" /etc/temporal/entrypoint.sh > "$launcher"
exec /bin/bash "$launcher" "$@"
'''

def env_literal(value):
    # Compose expands dollars in double-quoted dotenv values.
    return json.dumps(str(value).replace("$", "$$"), ensure_ascii=False)


def compose_data(path, data):
    # Compose parses JSON as YAML. Escape dollars before interpolation by Compose.
    path.touch(mode=0o600, exist_ok=False)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2).replace("$", "$$") + "\n")


def remove_services(text, names):
    for name in names:
        text = re.sub(rf"(?m)^  {re.escape(name)}:\n(?:(?: {{4,}}[^\n]*|)\n)*", "", text)
        text = re.sub(rf"(?m)^      {re.escape(name)}:\n        condition: [^\n]+\n", "", text)
    text = re.sub(r"(?m)^    depends_on:\n(?!      )", "", text)
    return re.sub(r"(?m)^  [a-z0-9-]+:\n(?!    )", "", text)


def replace_event_brokers(text, brokers, home_broker):
    text = re.sub(
        r"(?m)^(KAFKA_PAM_(?:WRITER|READER)_CONNECTION_BROKER)=.*$",
        lambda m: f"{m[1]}={';'.join(brokers)}", text,
    )
    return re.sub(
        r"(?m)^(KAFKA_ELK_WRITER_CONNECTION_BROKER)=" + re.escape(home_broker) + "$",
        lambda m: f"{m[1]}={';'.join(brokers)}", text,
    )


def configure_postgres_tls(tree, pg, services, connector_file):
    source, target = stage_aio_ca(tree, "postgresql", pg["ca_certificate"])
    mount = f"{source}:{target}:ro"
    libpq = {"PGSSLMODE": "verify-full", "PGSSLROOTCERT": target}
    params = urlencode({"search_path": "pam,public", "sslmode": "verify-full", "sslrootcert": target})
    dsn = f'postgres://{pg["host"]}:{pg["port"]}/{pg["database"]}?{params}'
    options = {
        "external-postgresql-check": libpq,
        "postgersql-insert-query-pam": libpq,
        "psql-events": libpq,
        "control": {"POSTGRES_CONNECTION_STRING": dsn, **libpq},
        "migrations-pam": {"POSTGRES_CONNECTION_STRING": dsn, **libpq},
        "web-api": {"POSTGRES_CONNECTION_STRING": dsn, **libpq},
        "web-auth": {"KC_DB_URL_PROPERTIES": f"?prepareThreshold=0&sslmode=verify-full&sslrootcert={target}"},
        "temporal-server": {
            "POSTGRES_TLS_ENABLED": "true", "POSTGRES_TLS_DISABLE_HOST_VERIFICATION": "false",
            "POSTGRES_TLS_CA_FILE": target, "POSTGRES_TLS_SERVER_NAME": pg["host"],
            "SQL_TLS_ENABLED": "true", "SQL_HOST_VERIFICATION": "true", "SQL_CA": target,
        },
        "kafka-connect": {},
    }
    for name, env in options.items():
        spec = services.setdefault(name, {})
        spec.setdefault("volumes", []).append(mount)
        spec.setdefault("environment", {}).update(env)
    quote = r'\"'
    text = connector_file.read_text()
    original = f'{quote}database.sslmode{quote}: {quote}disable{quote},'
    if text.count(original) != text.count("io.debezium.connector.postgresql.PostgresConnector"):
        raise ValueError("AIO: параметры PostgreSQL TLS не найдены во всех коннекторах Debezium")
    connector_file.write_text(text.replace(
        original, f'{quote}database.sslmode{quote}: {quote}verify-full{quote},\n'
                  f'    {quote}database.sslrootcert{quote}: {quote}{target}{quote},'))



def configure_kafka_tls(tree, kafka, services):
    source, target = stage_aio_ca(tree, "kafka", kafka["ca_certificate"])
    mount = f"{source}:{target}:ro"
    connect = services.setdefault("kafka-connect", {})
    connect.setdefault("volumes", []).append(mount)
    connect.setdefault("environment", {}).update(kafka_connect_tls(target))

    sender = services.setdefault("event-sender", {})
    sender.setdefault("volumes", []).append(mount)
    for role in ("PAM_READER", "PAM_WRITER", "ELK_WRITER"):
        prefix = f"KAFKA_{role}_CONNECTION_"
        sender.setdefault("environment", {}).update({
            prefix + "ENABLE_TLS": "true", prefix + "ENABLE_SKIP_VERIFY_TLS": "false",
            prefix + "TLS_CA_CERT": target,
        })

    services.setdefault("rsyslog", {}).setdefault("volumes", []).append(mount)
    update(tree / "volumes/rsyslog/rsyslog.conf", lambda text: text.replace(
        '"security.protocol=PLAINTEXT",', f'"security.protocol=SSL",\n            "ssl.ca.location={target}",'))

    (tree / "volumes/pam-trust/kafka-client.properties").write_text(kafka_tls_client_file(target))
    client = f"{target.rsplit('/', 1)[0]}/client.properties"
    services["kafka-init"] = {"volumes": [mount, f"../../volumes/pam-trust/kafka-client.properties:{client}:ro"]}
    return client



def configure_keycloak_backend_tls(tree, services):
    ca = "/bpam/volumes/certs/ca.pem"
    domain = next(line.split("=", 1)[1] for line in (tree / ".env").read_text().splitlines()
                  if line.startswith("VIRTUAL_HOST="))
    alias = f"keycloak.{domain}"
    endpoint = f"https://{alias}:8443"
    kc = services.setdefault("web-auth", {})
    kc.setdefault("depends_on", {})["terraform-certs"] = {"condition": "service_completed_successfully"}
    kc["networks"] = {"default": {"aliases": [alias]}}
    kc.setdefault("environment", {}).update({
        "KC_HTTP_ENABLED": "false", "KC_HTTP_MANAGEMENT_SCHEME": "http",
        "KC_HTTPS_PORT": "8443", "KC_HTTPS_CERTIFICATE_FILE": "/bpam/volumes/certs/traefik_server_cert.pem",
        "KC_HTTPS_CERTIFICATE_KEY_FILE": "/bpam/volumes/certs/traefik_server_key.pem",
    })

    envs = {
        "terraform-web-auth": {"TF_VAR_kc_url": endpoint, "SSL_CERT_FILE": ca},
        "web-auth-configure": {"KC_URL": endpoint + "/"},
        "control": {"KEYCLOAK_HOST": endpoint, "KEYCLOAK_SKIP_SSL": "false", "SSL_CERT_FILE": ca},
        "web-api": {"AUTH_KEYCLOAK_HOST": endpoint, "AUTH_KEYCLOAK_SKIP_SSL": "false", "SSL_CERT_FILE": ca},
        "event-sender": {"KEYCLOAK_HOST": endpoint, "WEB_API_INTEGRATION_KEYCLOAK_HOST": endpoint,
                         "SSL_CERT_FILE": ca},
    }
    for name in (*envs, "web-auth"):
        service = services.setdefault(name, {})
        service.setdefault("volumes", []).append("terraform_certs:/bpam/volumes/certs:ro")
        service.setdefault("environment", {}).update(envs.get(name, {}))

    # The release's provider sets this to true explicitly inside the image.
    services["terraform-web-auth"]["entrypoint"] = ["/bin/sh", "-ec",
        "config=/bpam/keycloak/versions.tf; "
        "grep -Eq 'tls_insecure_skip_verify[[:space:]]*=[[:space:]]*(true|false)' \"$config\"; "
        "sed -i -E 's/(tls_insecure_skip_verify[[:space:]]*=[[:space:]]*)true/\\1false/' \"$config\"; "
        "exec terragrunt \"$@\"", "pam-keycloak"]

    # Compose's generated overlay uses literal dollar escaping, so keep the
    # standard Compose interpolation in the release template and the dynamic file.
    template = tree / "compose/services/web-auth.compose.yml"
    label = "traefik.http.services.${COMPOSE_PROJECT_NAME:-bpam}-web-auth.loadbalancer.server"
    update(template, lambda text: text.replace(f"{label}.port=${{KC_HTTP_PORT:?err}}", f"{label}.port=8443")
           .replace(f"{label}.scheme=http", f"{label}.scheme=https\n"
                    f"      - {label}stransport=pam-keycloak@file")
           .replace("curl -sk", f"curl -sS --cacert {ca}"))

    dynamic = tree / "volumes/traefik/etc/traefik/dynamic/020-keycloak-transport.yml"
    dynamic.write_text(f"http:\n  serversTransports:\n    pam-keycloak:\n"
                       f"      serverName: keycloak.{domain}\n      insecureSkipVerify: false\n      rootCAs:\n        - {ca}\n")



def configure_control_grpc_tls(tree, services):
    certs = "/bpam/volumes/certs"
    ca = certs + "/ca.pem"
    client = {
        "EXTERNAL_CLIENTS_CONTROL_GRPC_SECURITY_ENABLED": "true",
        "EXTERNAL_CLIENTS_CONTROL_GRPC_SECURITY_CA_CERT": ca,
        "EXTERNAL_CLIENTS_CONTROL_GRPC_SECURITY_USE_MTLS": "false",
    }
    options = {
        "control": {
            "GRPC_COMMON_SECURITY_ENABLED": "true", "GRPC_COMMON_SECURITY_USE_MTLS": "false",
            "GRPC_COMMON_SECURITY_CERT": certs + "/control_server_cert.pem",
            "GRPC_COMMON_SECURITY_KEY": certs + "/control_server_key.pem",
        },
        "worker-ssh": {"CONTROL_GRPC_AUTH_USE_TLS": "true", "CONTROL_GRPC_AUTH_CA_CERT": ca,
                       "CONTROL_GRPC_AUTH_USE_MTLS": "false"},
        "worker-rdp-ctl": {"RDPCTL_GRPC_USE_SSL": "true", "RDPCTL_GRPC_USE_MTLS": "false",
                           "RDPCTL_GRPC_PEM_ROOT_CERTS_PATH": ca},
        "event-sender": {"CONTROL_GRPC_SECURITY_ENABLED": "true", "CONTROL_GRPC_SECURITY_CA_CERT": ca,
                         "CONTROL_GRPC_SECURITY_USE_MTLS": "false"},
        "worker-import-target": {"CONTROL_GRPC_SECURITY_ENABLED": "true",
                                 "CONTROL_GRPC_SECURITY_CA_CERT": ca, "CONTROL_GRPC_SECURITY_USE_MTLS": "false"},
        "web-api": client, "scheduler-worker": client,
        "audit-log-sender-ssh": client, "audit-log-sender-rdp": client,
    }
    for name, env in options.items():
        spec = services.setdefault(name, {})
        spec.setdefault("environment", {}).update(env)
        mount = f"terraform_certs:{certs}:ro"
        if mount not in spec.setdefault("volumes", []):
            spec["volumes"].append(mount)
    label = "traefik.http.services.${COMPOSE_PROJECT_NAME:-bpam}-control.loadbalancer"
    template = tree / "compose/services/control.compose.yml"
    update(template, lambda text: text.replace(f"{label}.server.scheme=h2c",
            f"{label}.server.scheme=https\n      - {label}.serversTransport=pam-control@file"))
    dynamic = tree / "volumes/traefik/etc/traefik/dynamic/021-control-transport.yml"
    dynamic.write_text(f"http:\n  serversTransports:\n    pam-control:\n"
                       f"      serverName: control\n      insecureSkipVerify: false\n      rootCAs:\n        - {ca}\n")



def configure_topic_batch(tree, brokers, client_properties):
    definition = tree / "compose/infra/kafka.compose.yml"
    text = definition.read_text()
    start = text.index("  kafka-init:\n")
    remaining = text[start + len("  kafka-init:\n"):]
    next_service = re.search(r"^  [^ \n#]", remaining, re.M)
    end = start + len("  kafka-init:\n") + next_service.start() if next_service else len(text)
    init = text[start:end]
    marker = "    entrypoint: bash\n    command:\n"
    if marker not in init or "kafka-topics.sh" not in init:
        raise ValueError("Неизвестный формат kafka-init в дистрибутиве")
    source = tree / "volumes/InitTopics.java"
    source.write_bytes(pkgutil.get_data("external_aio", "InitTopics.java"))
    args = ["--class-path", "/opt/bitnami/kafka/libs/*", "/tmp/InitTopics.java", brokers]
    if client_properties:
        args.append(client_properties)
    init = (init.split(marker)[0] + "    entrypoint: java\n    command: " + json.dumps(args)
            + "\n    volumes:\n      - ${COMPOSE_VOLUMES_PATH?err}/InitTopics.java:/tmp/InitTopics.java:ro\n")
    return text[:start] + init + text[end:], init


def configure_external_aio(tree, profile, config):
    values = {}
    files = set()
    services = {}
    pg, kafka, storage = (config[key] for key in ("postgresql", "kafka", "storage"))
    stock = tree / "compose"
    if existing(pg):
        values.update(DB_HOST=pg["host"], DB_PORT=pg["port"], DB_DATABASE=pg["database"],
                      DB_USERNAME=pg["username"], DB_PASSWORD=secret(pg, "password_file"),
                      DEBEIZUM_USER=pg["username"], DEBEIZUM_USER_PASSWD=secret(pg, "password_file"))
        files.add("postgres")
        connector_file = tree / "envs/infra/kafka-connectors-config.env"
        slots = connector_file.read_text().count("io.debezium.connector.postgresql.PostgresConnector")
        if not slots:
            raise ValueError("AIO: не найдены коннекторы Debezium")
        check = {"image": "localhost/postgres:latest", "entrypoint": ["psql", "-X", "-v", "ON_ERROR_STOP=1",
                 "-c", postgres_check(slots)], "restart": "no", "environment": {
                     "PGHOST": values["DB_HOST"], "PGPORT": str(values["DB_PORT"]),
                     "PGDATABASE": values["DB_DATABASE"], "PGUSER": values["DB_USERNAME"],
                     "PGPASSWORD": values["DB_PASSWORD"], "PGCONNECT_TIMEOUT": "10",
                 }}
        services["external-postgresql-check"] = check
        for service in ("web-auth", "migrations-pam", "temporal-server"):
            services[service] = {"depends_on": {"external-postgresql-check": {
                "condition": "service_completed_successfully"}}}
        services["temporal-server"]["entrypoint"] = ["/bin/bash", "-ec", TEMPORAL_ENTRYPOINT, "temporal"]
        services["temporal-server"]["command"] = ["autosetup"]
        if profile == "all":
            events = stock / "services/events.compose.yml"
            original = events.read_text()
            start = original.index("          IF NOT EXISTS (SELECT 1 FROM pg_roles")
            end = original.index("          END IF;", start) + len("          END IF;")
            original = original[:start] + original[end:]
            original = re.sub(r"(?m)^ +ALTER TABLE .* OWNER TO .*;\n", "", original)
            original = original.replace("    entrypoint: psql\n", '    entrypoint: ["psql", "-X", "-v", "ON_ERROR_STOP=1"]\n')
            events.write_text(original)
            # Inject the already JSON-escaped password into each connector below.
            password = json.dumps(values["DB_PASSWORD"], ensure_ascii=False)[1:-1]
            patch_connector_password(connector_file, password)
        if "ca_certificate" in pg:
            configure_postgres_tls(tree, pg, services, connector_file)

    if existing(kafka):
        if profile != "all":
            raise ValueError("Для внешней Kafka выберите профиль all")
        brokers = kafka["bootstrap_servers"]
        files.add("kafka")
        bootstrap = ",".join(brokers)
        client_option = configure_kafka_tls(tree, kafka, services) if kafka["security_protocol"] == "SSL" else ""
        for file in ("envs/infra/kafka-connect.env", "envs/infra/kafka-connectors-config.env"):
            update(tree / file, lambda text: text.replace("kafka:9091", ",".join(brokers)))
        update(tree / "envs/services/event-sender.env", lambda text: replace_event_brokers(text, brokers, "kafka:9091"))
        update(tree / "volumes/rsyslog/rsyslog.conf", lambda text: text.replace(
            'broker=["kafka:9091"]', "broker=" + json.dumps(brokers)))
        _, init = configure_topic_batch(tree, bootstrap, client_option)
        (stock / "infra/kafka-external.compose.yml").write_text("services:\n" + init)
    elif profile == "all":
        definition, _ = configure_topic_batch(tree, "kafka:9091", "")
        (stock / "infra/kafka.compose.yml").write_text(definition)

    if existing(storage):
        endpoint, tls = s3_values(storage)
        files.add("minio")
        address = urlsplit("//" + endpoint)
        values.update(MINIO_HOST=endpoint.rsplit(":", 1)[0], MINIO_PORT=address.port,
                      MINIO_BUCKET=storage["bucket"], MINIO_ROOT_USER=storage["access_key"],
                      MINIO_ROOT_PASSWORD=secret(storage, "secret_key_file"))
        services["external-storage-check"] = {
            "image": "localhost/minio_mc:latest", "entrypoint": ["/bin/sh", "-ec", S3_CHECK],
            "restart": "no", "environment": {
                "PAM_S3_URL": storage["endpoint"], "PAM_S3_USER": values["MINIO_ROOT_USER"],
                "PAM_S3_PASSWORD": values["MINIO_ROOT_PASSWORD"], "PAM_BUCKET": storage["bucket"],
            },
        }
        authority = None
        if "ca_certificate" in storage:
            source, target = stage_aio_ca(tree, "s3", storage["ca_certificate"])
            authority = f"{source}:{target}:ro"
            check = services["external-storage-check"]
            check["volumes"] = [authority]
            check["environment"]["PAM_S3_CA"] = target
        for service in ("control", "web-api", "audit-log-sender-ssh", "audit-log-sender-rdp"):
            if not any(re.search(rf"(?m)^  {service}:$", path.read_text())
                       for path in (stock / "overlays").glob(f"{profile}.compose.yml")):
                continue
            env = {"S3_USE_SSL": str(tls).lower(), "S3_TLS_ENABLED": str(tls).lower()}
            if authority:
                services.setdefault(service, {}).setdefault("volumes", []).append(authority)
                env["SSL_CERT_DIR"] = f"{SYSTEM_CA_DIRS}:{target.rsplit('/', 1)[0]}"
            if service.startswith("audit-log"):
                env["STORAGE_S3_USE_SSL"] = str(tls).lower()
                env.update(S3_ACCESS_KEY_ID=values["MINIO_ROOT_USER"],
                           S3_SECRET_ACCESS_KEY=values["MINIO_ROOT_PASSWORD"])
            services.setdefault(service, {}).update(environment=env, depends_on={
                "external-storage-check": {"condition": "service_completed_successfully"}})

    if values:
        with (tree / ".env").open("a") as out:
            for name, value in values.items():
                out.write(f"{name}={env_literal(value)}\n")
    if config["tls"].get("keycloak_backend"):
        configure_keycloak_backend_tls(tree, services)
    if config["tls"].get("control_grpc"):
        configure_control_grpc_tls(tree, services)
    if files:
        stack_path = stock / f"stacks/{profile}.compose.yml"
        names = files | ({"minio-init"} if "minio" in files else set())
        for name in files:
            if name == "kafka":
                update(stack_path, lambda text: text.replace("../infra/kafka.compose.yml", "../infra/kafka-external.compose.yml"))
            else:
                update(stack_path, lambda text: remove(text, f"  - ../infra/{name}.compose.yml\n"))
        update(stock / f"overlays/{profile}.compose.yml", lambda text: remove_services(text, names))
    if services:
        compose_data(tree / "compose/external.compose.yml", {"services": services})


def patch_connector_password(path, password):
    if '${DEBEIZUM_USER_PASSWD}' not in path.read_text():
        raise ValueError("Шаблоны Debezium AIO не совпадают с поддерживаемым форматом")
    # Keep the secret separate from release templates. Double-quoted env-file
    # expansion inserts the JSON fragment without evaluating it a second time.
    update(path, lambda text: text.replace('${DEBEIZUM_USER_PASSWD}', '${PAM_CDC_JSON_PASSWORD}'))
    with (path.parents[2] / ".env").open("a") as out:
        out.write("PAM_CDC_JSON_PASSWORD=" + env_literal(password) + "\n")
