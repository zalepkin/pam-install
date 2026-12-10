"""Fresh installation of the PAM AIO Compose deployment."""
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess
import tempfile

from config_storage import VAULT_KEY, VAULT_MOUNT, save_configuration
from external_aio import configure_external_aio
from install_config import installation_plan, read_install_config, use_portal_certificate
from image_cache import prepare_remote_loader
from payload import inspect_bundle, materialize, native_archive
from preflight import ssh_command, ssh_environment, ssh_session, valid_host
from stage import check_target, transfer

PROFILES = ("all",)
SECRET_VARIABLES = (
    "DB_PASSWORD", "DEBEIZUM_USER_PASSWD", "MINIO_ROOT_PASSWORD",
    "KEYCLOAK_ADMIN_PASSWORD", "KEYCLOAK_CLIENT_SECRET", "KEYCLOAK_MFA_CLIENT_SECRET",
    "KEYCLOAK_USERS_PAM_ADMIN_PASSWORD", "KEYCLOAK_USERS_PAM_IS_ADMIN_PASSWORD",
    "KEYCLOAK_USERS_PAM_USER_PASSWORD", "KEYCLOAK_USERS_SHADOWUSER_PASSWORD",
    "AUTH_KEYCLOAK_INTEGRATION_REALM_CLIENT_PASSWORD", "WEB_API_KEYCLOAK_USER_INTEGRATION_PASSWORD",
)

CONNECT_PROBE = r"""
import json
import re
import sys
from urllib.request import urlopen

expected = set(re.findall(r'\["([a-z0-9_]+)"\]=', " ".join(json.load(sys.stdin))))
with urlopen("http://127.0.0.1:8082/connectors?expand=status", timeout=5) as response:
    statuses = json.load(response)
ready = set()
for name, entry in statuses.items():
    status = entry["status"]
    tasks = status["tasks"]
    if status["connector"]["state"] == "RUNNING" and tasks and all(
        task["state"] == "RUNNING" for task in tasks
    ):
        ready.add(name)
sys.exit(not expected or not expected <= ready)
"""

COMPOSE_SETUP = r"""
project="bpam-$profile"
export COMPOSE_PROJECT_NAME=$project
compose() {
    if [ -f compose/external.compose.yml ]; then
        set -- -f compose/external.compose.yml "$@"
    fi
    docker compose -p "$project" \
      -f "compose/stacks/$profile.compose.yml" -f "compose/overlays/$profile.compose.yml" \
      --env-file envs/.env --env-file "envs/stacks/$profile.env" \
      --env-file "envs/overlays/$profile.env" --env-file .env "$@"
}
"""

APPLY = r"""
set -eu
cd -- "$1"
profile=$2
domain=$3
balance=$4
balance_ca=$5
control_tls=$6
__COMPOSE_SETUP__
lock=/tmp/pam-aio-install.lock
umask 077
mkdir -- "$lock" || exit 57
trap 'rmdir -- "$lock"' EXIT
trap 'exit 58' HUP INT TERM

if docker network inspect pam-backend >/dev/null 2>&1; then
    exit 51
fi
existing=$(docker ps -aq --filter "label=com.docker.compose.project=$project") || exit 51
volumes=$(docker volume ls -q --filter "label=com.docker.compose.project=$project") || exit 51
if [ -n "$existing" ] || [ -n "$volumes" ]; then
    exit 51
fi

if [ "$7" = stock ]; then
    make "$profile" || exit 62
fi
refs=$(compose config --images) || exit 52
[ -n "$refs" ] || exit 52
services=$(compose config --services) || exit 52
[ -n "$services" ] || exit 52
if [ "$7" != stock ]; then
for image in images/*.tar.gz; do
    [ -f "$image" ] || exit 53
    sh pam-load-image.sh "$image" >/dev/null || exit 53
done
fi
for image in $refs; do
    platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image") || exit 54
    [ "$platform" = linux/amd64 ] || exit 54
done
failed_job() {
    id=$(compose ps -a -q "$1" 2>/dev/null) || return 1
    [ -n "$id" ] || return 1
    status=$(docker inspect --format '{{.State.Status}} {{.State.ExitCode}}' "$id") || return 1
    case "$status" in
      "exited 0") return 1 ;;
      "exited "*) return 0 ;;
      *) return 1 ;;
    esac
}
if [ "$7" != stock ] && ! compose up -d --pull never --no-build; then
    if failed_job external-postgresql-check; then exit 59; fi
    if failed_job kafka-init; then exit 60; fi
    if failed_job external-storage-check; then exit 61; fi
    exit 55
fi
services_ready() {
    ids=$(compose ps -a -q) || return 1
    [ -n "$ids" ] || return 1
    status=$(docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}} {{or .HostConfig.RestartPolicy.Name "no"}} {{.State.Status}} {{.State.ExitCode}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' $ids) || return 1
    printf '%s\n' "$status" | awk -v expected="$services" '
      $2 == "no" && $3 == "exited" && $4 == 0 { ready[$1] = 1 }
      $2 != "no" && $3 == "running" && ($5 == "healthy" || $5 == "none") { ready[$1] = 1 }
      END { split(expected, names); for (name in names) if (!ready[names[name]]) exit 1 }
    '
}
connectors_ready() {
    creator=$(compose ps -a -q kafka-connect-connector-creator) || return 1
    [ -n "$creator" ] || return 1
    docker inspect --format '{{json .Config.Cmd}}' "$creator" |
      compose exec -T kafka-connect python3 -c __CONNECT_PROBE__ >/dev/null 2>&1
}
portal_ready() {
    path=$1
    if [ -z "$balance" ]; then
        compose exec -T traefik curl -fsSk --connect-timeout 2 --max-time 4 \
          --resolve "$domain:443:127.0.0.1" "https://$domain$path" >/dev/null 2>&1
    else
        set -- --resolve "$domain:443:$balance" "https://$domain$path"
        if [ -n "$balance_ca" ]; then
            set -- --cacert "$balance_ca" "$@"
        fi
        compose exec -T traefik curl -fsS --connect-timeout 2 --max-time 4 "$@" >/dev/null 2>&1
    fi
}
control_tls_ready() {
    [ "$control_tls" = "false" ] && return 0
    compose exec -T traefik curl -sS --http2 --connect-timeout 2 --max-time 4 \
      --cacert /bpam/volumes/certs/ca.pem --resolve "control:9080:127.0.0.1" \
      "https://control:9080/" >/dev/null 2>&1
}
for attempt in $(seq 1 36); do
    if services_ready && connectors_ready && control_tls_ready &&
       compose exec -T vault vault status >/dev/null 2>&1 &&
       portal_ready / && portal_ready /auth/realms/pam/.well-known/openid-configuration; then
        exit 0
    fi
    sleep 5
done
exit 56
"""
APPLY = APPLY.replace("__CONNECT_PROBE__", shlex.quote(CONNECT_PROBE)).replace("__COMPOSE_SETUP__", COMPOSE_SETUP)

VAULT_AIO_SCRIPT = rf"""
unset VAULT_SKIP_VERIFY VAULT_TOKEN VAULT_NAMESPACE
export VAULT_MAX_RETRIES=0
test -r "$VAULT_CACERT"
VAULT_TOKEN=$(awk '/^Initial Root Token: / {{print $NF; exit}}' /vault/unseal/init.keys)
test -n "$VAULT_TOKEN"
export VAULT_TOKEN
if ! vault secrets enable -path={VAULT_MOUNT} -version=2 kv >/dev/null 2>&1; then
    vault read -format=json sys/mounts/{VAULT_MOUNT}/tune | grep -Eq '"version"[[:space:]]*:[[:space:]]*"2"'
fi
vault write {VAULT_MOUNT}/data/{VAULT_KEY} - >/dev/null
"""

# Use the stock init service's network and bootstrap mounts for the one-off client.
VAULT_COMPOSE_RUN = (
    "run", "--rm", "--no-deps", "--pull", "never", "-T",
    "--entrypoint", "/bin/sh", "vault-init", "-ec", VAULT_AIO_SCRIPT,
)


def save_aio_vault(args, payload):
    script = 'set -eu\ncd -- "$1"\nprofile=$2\n' + COMPOSE_SETUP + 'shift 2\ncompose "$@"\n'
    remote = shlex.join(("sh", "-c", script, "pam-aio-vault", args.directory, args.profile, *VAULT_COMPOSE_RUN))
    subprocess.run(ssh_command(args, remote), input=payload, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=60, check=True, env=ssh_environment(args))

APPLY_ERRORS = {
    62: "Штатная цель Makefile завершилась с ошибкой",
    51: "Docker уже содержит сеть, контейнеры или тома PAM либо Docker недоступен",
    52: "Docker Compose не смог построить конфигурацию выбранного профиля",
    53: "Не удалось загрузить локальный Docker-образ",
    54: "Требуемый Docker-образ отсутствует или не соответствует linux/amd64",
    55: "Docker Compose не смог запустить профиль",
    56: "Полный профиль, портал или Keycloak не прошли проверку готовности",
    57: "На узле уже выполняется установка AIO или остался каталог блокировки /tmp/pam-aio-install.lock",
    59: "Внешний PostgreSQL не прошёл проверку подключения, прав или logical replication",
    60: "Kafka недоступна или не удалось создать топики PAM",
    61: "Внешний S3 не прошёл проверку чтения, записи или удаления тестового объекта",
}


def fix_stock_event_filters(tree):
    variables = (tree / "envs/.env").read_text()
    if not re.search(r"^RELEASE_VERSION=(?:2\.7\.2|2\.8\.0)\s*$", variables, re.M):
        return
    config = tree / "envs/infra/kafka-connectors-config.env"
    original = config.read_text()
    corrected = original
    tables = ("password_policy", "second_hand_requests")
    for table in tables:
        corrected = corrected.replace(
            "${KEYCLOAK_SCHEME}." + table, "${DB_SCHEME}." + table
        )
    if corrected != original:
        config.write_text(corrected)
    events = tree / "compose/services/events.compose.yml"
    original = events.read_text()
    pattern = r"          IF to_regclass\('\$\{DB_SCHEME:\?err\}\.policy'\).*?          END IF;\n"
    block = re.search(pattern, original, flags=re.DOTALL)
    if not block:
        raise ValueError("Не найдена штатная настройка PostgreSQL для событий AIO")
    additions = [
        block.group().replace(".policy", f".{table}")
        for table in tables if f".{table} OWNER TO" not in original
    ]
    if additions:
        events.write_text(original[:block.end()] + "\n" + "\n".join(additions) + original[block.end():])
    overlay = tree / "compose/overlays/all.compose.yml"
    original = overlay.read_text()
    stage = "  kafka-connect-connector-creator:\n    depends_on:\n"
    before_connectors = stage + "      psql-events:\n        condition: service_completed_successfully\n"
    if before_connectors not in original:
        if stage not in original:
            raise ValueError("Не найдена точка запуска настройки коннекторов AIO")
        overlay.write_text(original.replace(stage, before_connectors, 1))
    postgres = tree / "compose/infra/postgres.compose.yml"
    original = postgres.read_text()
    corrected = original.replace("max_replication_slots=20\n", "max_replication_slots=30\n")
    corrected = corrected.replace("max_wal_senders=25\n", "max_wal_senders=30\n")
    if corrected != original:
        postgres.write_text(corrected)


def configure_startup_order(tree):
    overlay = tree / "compose/overlays/all.compose.yml"
    text = overlay.read_text()
    kafka_init = "  kafka-init:\n    depends_on:\n"
    if kafka_init not in text:
        raise ValueError("В полном профиле AIO отсутствует штатный этап kafka-init")
    # Keep Kafka clients from starting their JVMs during Keycloak's first apply.
    text = text.replace(kafka_init, kafka_init + "      terraform-web-auth:\n"
                        "        condition: service_completed_successfully\n", 1)
    events = "  psql-events:\n    depends_on:\n"
    if events not in text:
        raise ValueError("В полном профиле AIO отсутствует штатный этап psql-events")
    # The stock SQL creates concurrent indexes on tables whose replica
    # identity is changed by psql-events. Let the indexes complete first.
    text = text.replace(events, events + "      postgersql-insert-query-pam:\n"
                        "        condition: service_completed_successfully\n", 1)
    for service, period in (("web-auth", "3m"), ("vault", "1m"), ("kafka-connect", "2m")):
        marker = f"  {service}:\n"
        if marker not in text:
            raise ValueError(f"В полном профиле AIO отсутствует настройка {service}")
        text = text.replace(marker, marker + f"    healthcheck:\n      start_period: {period}\n", 1)
    for service in ("terraform-web-auth", "terraform-vault"):
        text += f"\n  {service}:\n    environment:\n      TF_CLI_ARGS_apply: -parallelism=3\n"
    overlay.write_text(text)



def configure_aio_28(tree):
    migrations = tree / "volumes/database/migrations"
    # The stock SQL runner reads only top-level files in lexical order.
    role_sql = "001-role_id_to_keycloak_id.sql"
    shutil.copyfile(migrations / "2.8" / role_sql, migrations / "002-role_id_to_keycloak_id.sql")
    overlay = tree / "compose/overlays/all.compose.yml"
    text = overlay.read_text()
    # MinIO selects HTTP at startup if Terraform has not written its keypair yet.
    if "  minio:\n" not in text:
        text = text.replace("services:\n", "services:\n  minio:\n    depends_on:\n"
                            "      terraform-certs:\n        condition: service_completed_successfully\n", 1)
    for service, dependency in (("postgersql-insert-query-pam", "terraform-web-auth"),
                                ("control", "postgersql-insert-query-pam")):
        marker = f"  {service}:\n    depends_on:\n"
        if text.count(marker) != 1:
            raise ValueError(f"В профиле PAM 2.8 отсутствует ожидаемая настройка {service}")
        text = text.replace(marker, marker + f"      {dependency}:\n        condition: service_completed_successfully\n")
    marker = "  kafka:\n    depends_on:\n"
    if text.count(marker) != 1:
        raise ValueError("В профиле PAM 2.8 отсутствует ожидаемая настройка Kafka")
    overlay.write_text(text.replace(marker, "  kafka:\n    healthcheck:\n      timeout: 60s\n    depends_on:\n"))


def configure(tree, domain, profile, *, stock=False):
    paths = (
        "Makefile", "envs/.env", f"compose/stacks/{profile}.compose.yml",
        f"compose/overlays/{profile}.compose.yml", f"envs/stacks/{profile}.env",
        f"envs/overlays/{profile}.env",
    )
    if any(not (tree / item).is_file() for item in paths):
        raise ValueError(f"В дистрибутиве отсутствует штатный профиль AIO {profile}")
    base = dict(re.findall(r"^([A-Z][A-Z_0-9]*)=(.*)$", (tree / "envs/.env").read_text(), re.M))
    username = base.get("KEYCLOAK_USERS_PAM_ADMIN_USERNAME", "").strip().strip("'\x22")
    if not username or set(SECRET_VARIABLES) - base.keys():
        raise ValueError("Шаблоны учётных данных не совпадают с поддерживаемым форматом AIO")
    if profile == "all":
        release_28 = base.get("RELEASE_VERSION") == "2.8.0"
        if not stock or release_28:
            fix_stock_event_filters(tree)
        if not stock:
            configure_startup_order(tree)
        if release_28:
            configure_aio_28(tree)
    values = {name: "PAM9a" + secrets.token_hex(18) for name in SECRET_VARIABLES}
    fd = os.open(tree / ".env", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        output.write(f"VIRTUAL_HOST={domain}\n")
        if stock:
            output.write(f"TARGET={profile}\n")
        for name, value in values.items():
            output.write(f"{name}={value}\n")
    return {"username": username, "password": values["KEYCLOAK_USERS_PAM_ADMIN_PASSWORD"]}


def store_credentials(path, credentials):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        json.dump(credentials, output, ensure_ascii=False, indent=2)
        output.write("\n")


def validate_portal_domain(domain):
    if not valid_host(domain) or not re.fullmatch(r"[a-zA-Z0-9.-]+\.[a-zA-Z0-9-]+", domain):
        raise ValueError("Для портала укажите DNS-имя, например pam.example.org")


def install_aio(args, parameters=None, storage=None, progress=lambda percent, message: None):
    with ssh_session(args):
        return install_aio_session(args, parameters, storage, progress)


def install_aio_session(args, parameters, storage, progress):
    validate_portal_domain(args.domain)
    args.mode = "aio"
    if parameters is None:
        parameters = read_install_config(args.config)
    pending = installation_plan(args.mode, parameters)["activation_pending"]
    if pending:
        raise ValueError(". ".join(pending))
    balance = parameters["load_balancer"]
    balance_ca = ""
    if balance["source"] == "existing" and parameters["tls"]["source"] == "generated":
        balance_ca = "/bpam/volumes/certs/ca.pem"
    progress(5, "Проверяю ВМ и дистрибутив…")
    facts = check_target(args)
    size = inspect_bundle(args.bundle)["modes"]["aio"]["bytes"]
    with tempfile.TemporaryDirectory(prefix="pam-install-aio-") as directory:
        tree = Path(directory) / "deployment"
        progress(15, "Распаковываю дистрибутив…")
        result = materialize(args.bundle, "aio", tree)
        stock = native_archive(args.bundle) and parameters == read_install_config()
        if stock and facts.get("jq") != "yes" and re.search(r"\bjq\s", (tree / "Makefile").read_text()):
            raise ValueError("Штатному Makefile нужен jq на ВМ. Установите пакет jq и повторите запуск.")
        credentials = configure(tree, args.domain, args.profile, stock=stock)
        use_portal_certificate(tree, parameters["tls"])
        if "ca_certificate" in balance:
            target = tree / "volumes/traefik/certs-custom/lb-ca.pem"
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(balance["ca_certificate"], target)
            balance_ca = "/bpam/volumes/traefik-certs-custom/lb-ca.pem"
        configure_external_aio(tree, args.profile, parameters)
        prepare_remote_loader(tree)
        if stock:
            makefile = tree / "Makefile"
            recipe = makefile.read_text()
            command = 'docker load -i "$$image";'
            if recipe.count(command) != 1:
                raise ValueError("Не найдена штатная команда загрузки образов")
            makefile.write_text(recipe.replace(command, 'sh pam-load-image.sh "$$image" || exit 1;'))
        store_credentials(args.credentials_out, credentials)
        progress(40, "Передаю файлы на ВМ…")
        transfer(tree, args, size)
    command = ssh_command(
        args, shlex.join(("sh", "-c", APPLY, "pam-aio", args.directory, args.profile, args.domain,
                               balance.get("address", ""), balance_ca,
                               str(parameters["tls"].get("control_grpc", False)).lower(),
                               "stock" if stock else "custom")),
    )
    progress(65, "Запускаю деплой на ВМ и проверяю сервисы…")
    completed = subprocess.run(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        timeout=45 * 60, check=False, env=ssh_environment(args),
    )
    if completed.returncode:
        reason = APPLY_ERRORS.get(completed.returncode, f"SSH завершился с кодом {completed.returncode}")
        raise ValueError(f"{reason}. Файлы деплоя находятся в {args.host}:{args.directory}")
    return {
        **result, "host": args.host, "directory": args.directory,
        "profile": args.profile, "portal": f"https://{args.domain}/",
        "credentials_file": str(args.credentials_out),
        **save_configuration(storage, parameters, "aio", result["release"], lambda payload: save_aio_vault(args, payload)),
    }
