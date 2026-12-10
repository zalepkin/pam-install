"""Shared input and staging helpers for site-owned PAM services."""
from urllib.parse import urlsplit
import shutil


POSTGRES_CHECK = """
DO $pam$
BEGIN
  IF pg_is_in_recovery() OR current_setting('wal_level') <> 'logical' THEN
    RAISE EXCEPTION 'PAM needs writable PostgreSQL with wal_level=logical';
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = current_user AND (rolreplication OR rolsuper)) THEN
    RAISE EXCEPTION 'PAM database role needs REPLICATION for Debezium';
  END IF;
  IF current_setting('max_replication_slots')::int - (SELECT count(*) FROM pg_replication_slots) < __SLOTS__ THEN
    RAISE EXCEPTION 'PAM needs __SLOTS__ free logical replication slots for a fresh installation';
  END IF;
  IF current_setting('max_wal_senders')::int - (SELECT count(*) FROM pg_stat_replication) < __SLOTS__ THEN
    RAISE EXCEPTION 'PAM needs __SLOTS__ free WAL senders';
  END IF;
END
$pam$;
CREATE SCHEMA IF NOT EXISTS pam;
CREATE SCHEMA IF NOT EXISTS pam_auth;
"""

def postgres_check(slots):
    return POSTGRES_CHECK.replace("__SLOTS__", str(slots))


TLS_DIR = "/run/pam-trust"
SYSTEM_CA_DIRS = "/etc/ssl/certs:/etc/pki/tls/certs"


def stage_aio_ca(tree, name, certificate):
    source = f"volumes/pam-trust/{name}-ca.pem"
    target = tree / source
    target.parent.mkdir(exist_ok=True)
    shutil.copyfile(certificate, target)
    return f"../../{source}", f"{TLS_DIR}/{name}/{name}-ca.pem"


S3_CHECK = """set -eu
MC_CONFIG_DIR=$(mktemp -d)
export MC_CONFIG_DIR
if [ -n "${PAM_S3_CA:-}" ]; then
    mkdir -p "$MC_CONFIG_DIR/certs/CAs"
    cp "$PAM_S3_CA" "$MC_CONFIG_DIR/certs/CAs/pam-s3.pem"
fi
mc alias set site "$PAM_S3_URL" "$PAM_S3_USER" "$PAM_S3_PASSWORD" >/dev/null
object="pam-installer-check-$(cat /proc/sys/kernel/random/uuid)"
trap 'mc rm "site/$PAM_BUCKET/$object" >/dev/null 2>&1 || true; rm -rf "$MC_CONFIG_DIR"' EXIT
printf 'pam' | mc pipe "site/$PAM_BUCKET/$object" >/dev/null
test "$(mc cat "site/$PAM_BUCKET/$object")" = pam
mc ls "site/$PAM_BUCKET" >/dev/null
mc rm "site/$PAM_BUCKET/$object" >/dev/null
rm -rf "$MC_CONFIG_DIR"
trap - EXIT
"""


def existing(config):
    return config["source"] == "existing"


def secret(config, key):
    value = config[key].read_text().rstrip("\r\n")
    if not value or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError(f"{key}: ожидается непустой секрет в одну строку")
    return value


def s3_values(config):
    url = urlsplit(config["endpoint"])
    authority = url.netloc if url.port else f"{url.netloc}:{443 if url.scheme == 'https' else 80}"
    return authority, url.scheme == "https"


def kafka_tls_properties(ca):
    return {
        "security.protocol": "SSL",
        "ssl.truststore.type": "PEM",
        "ssl.truststore.location": ca,
        "ssl.endpoint.identification.algorithm": "https",
    }


def kafka_connect_tls(ca):
    return {
        ("CONNECT_" + prefix + key.replace(".", "_")).upper(): value
        for prefix in ("", "producer_", "consumer_", "admin_")
        for key, value in kafka_tls_properties(ca).items()
    }


def kafka_tls_client_file(ca):
    return "".join(f"{key}={value}\n" for key, value in kafka_tls_properties(ca).items())



def remove(text, section):
    if section not in text:
        raise ValueError("Структура дистрибутива изменилась. Не найдена настройка для внешнего сервиса")
    return text.replace(section, "")


def update(path, transform):
    before = path.read_text()
    after = transform(before)
    if after != before:
        path.write_text(after)
