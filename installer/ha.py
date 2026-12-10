"""Orchestrate the bundled PAM HA playbooks from a Docker controller."""
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
from types import SimpleNamespace
import zipfile

from config_storage import VAULT_KEY, VAULT_MOUNT, save_configuration
from external_ha import POSTGRES_IMAGE, S3_IMAGE, configure_external_ha
from external_services import existing
from install_config import read_install_config, wizard_plan
from payload import load_manifest, materialize, verify_blob
from preflight import (
    KEY_SSH_OPTIONS, PASSWORD_SSH_OPTIONS, check_facts, probe, ssh_command, ssh_environment,
    ssh_session, valid_host, validate_ssh_access,
)

STEPS = (
    ("certs", "selsigned_certificates.yml", ()),
    ("postgresql", "postgresql.yml", ("--limit", "pam-postgresql-01")),
    ("postgresql-init", "postgresql-init.yml", ("--limit", "pam-postgresql-01")),
    ("nfs", "nfs-server.yml", ()),
    ("load-balancer", "external-lb.yml", ()),
    ("pam", "pam.yml", ("--skip-tags", "docker")),
    ("events", "events.yml", ("--skip-tags", "docker")),
)
APP_GROUPS = (
    "pam_main", "pam_worker_ssh", "pam_worker_rdp", "pam_temporal",
    "pam_kafka", "pam_debezium", "pam_event_sender",
)
INFRA_GROUPS = ("pam_postgresql", "pam_nfs", "pam_external_lb")
OS_PACKAGES = {
    "astra": {
        "docker": ("python3-docker", "python3-requests"),
        "postgres": ("postgresql-15", "postgresql-contrib", "python3-psycopg2"),
        "storage": ("nfs-kernel-server",),
        "nfs_client": ("nfs-common",),
    },
    "alt": {
        "docker": ("python3-module-docker", "python3-module-requests"),
        "postgres": ("postgresql15-server", "postgresql15-contrib", "python3-module-psycopg2"),
        "storage": ("nfs-server", "rpcbind"),
        "nfs_client": ("nfs-clients",),
    },
}


def run_logged(command, log, label, timeout=300, capture=False, source=None, env=None):
    done = subprocess.run(
        command, stdin=source if source is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE if capture else log, stderr=log, timeout=timeout, check=False, env=env,
    )
    if done.returncode:
        raise ValueError(f"{label}. Код {done.returncode}. Журнал: {log.name}")
    return done.stdout


def copy_site(tree, source):
    environment = tree / "hosts" / "site"
    shutil.copytree(tree / "hosts" / "example", environment)
    if source is None:
        return environment
    if not (source / "inventory").is_dir():
        raise ValueError("--site должен содержать папку inventory")
    for path in source.rglob("*"):
        target = environment / path.relative_to(source)
        if path.is_symlink() or not (path.is_dir() or stat.S_ISREG(path.stat().st_mode)):
            raise ValueError("В конфигурации площадки допустимы только обычные файлы и каталоги")
        if path.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
            target.chmod(0o600)
    return environment


def image_plan(bundle, tree, config):
    with zipfile.ZipFile(bundle) as archive:
        manifest = load_manifest(archive)
        files = manifest["modes"]["ha"]["files"]
        images = {
            info["image"]: name for name, info in files.items()
            if info.get("platform") == "linux/amd64" and info.get("image")
        }
        launch = (tree / "pam-deploy.sh").read_text()
        image = re.search(r"^DEPLOER_VERSION=(deploer:[\w.-]+)$", launch, re.M)
        if image is None or image[1] not in images:
            raise ValueError("В пакете не найден штатный HA-образ деплоя")
        controller = images.pop(image[1])
        settings = (tree / "hosts/site/inventory/group_vars/all/00-all.yml").read_text()
        shared_tag = re.search(r"^rsyslog_kafka_version:\s*([\w.-]+)", settings, re.M)
        shared = [f"localhost/rsyslog_kafka:{shared_tag[1]}"] if shared_tag else []
        if existing(config["postgresql"]):
            shared.append(POSTGRES_IMAGE)
        if existing(config["storage"]):
            shared.append(S3_IMAGE)
        for tag in shared:
            if tag not in images:
                for name, info in manifest["modes"]["aio"]["files"].items():
                    if info.get("image") == tag and info.get("platform") == "linux/amd64":
                        target = tree / name
                        target.parent.mkdir(parents=True, exist_ok=True)
                        with target.open("xb") as output:
                            verify_blob(archive, name, info, output)
                        images[tag] = name
                        break
                else:
                    raise ValueError(f"В дистрибутиве отсутствует образ {tag} для HA")
    aliases = {}
    kafka = (tree / "hosts/site/service_vars/pam_kafka_controller.yml").read_text()
    if not existing(config["kafka"]) and "/bitnamilegacy/" in kafka:
        for tag in images:
            if tag.startswith("localhost/bitnami/kafka:"):
                aliases[tag.replace("/bitnami/", "/bitnamilegacy/")] = tag
        if not aliases and not any(tag.startswith("localhost/bitnamilegacy/kafka:") for tag in images):
            raise ValueError("В дистрибутиве отсутствует образ брокера Kafka для HA")
    return image[1], controller, images, aliases


def docker_runner(tree, deployer, *, offline=False):
    mount = f"type=bind,source={tree},target=/opt/pam"
    command = [
        "docker", "run", "--rm", "--pull", "never", "--platform", "linux/amd64",
        "--network", "none" if offline else "bridge",
        "--workdir", "/opt/pam",
        "-e", "ANSIBLE_NOCOLOR=1",
        "-e", "ANSIBLE_HOST_KEY_CHECKING=True",
    ]
    if offline:
        command.extend(["--read-only", "--tmpfs", "/tmp:exec", "-e", "ANSIBLE_HOME=/tmp/ansible"])
        mount += ",readonly"
    return [*command, "--mount", mount], deployer


def inventory_groups(inventory, config=None):
    def hosts(group, seen=frozenset()):
        if group in seen:
            raise ValueError(f"Цикл групп Ansible в {group}")
        data = inventory.get(group, {})
        found = set(data.get("hosts", []))
        for child in data.get("children", []):
            found.update(hosts(child, seen | {group}))
        return found

    groups = {name: hosts(name) for name in (*APP_GROUPS, *INFRA_GROUPS, "pam_cert_issuer")}
    omitted = set()
    if config:
        omitted.update(group for key, group in (("postgresql", "pam_postgresql"), ("kafka", "pam_kafka"))
                       if existing(config[key]))
    balance_config = config.get("load_balancer", {}) if config else {}
    if balance_config.get("source") == "existing":
        omitted.add("pam_external_lb")
    missing = [g for g, nodes in groups.items() if not nodes and g not in omitted]
    if missing:
        raise ValueError("В полном HA нужны непустые группы: " + ", ".join(missing))
    if "pam_postgresql" not in omitted and "pam-postgresql-01" not in groups["pam_postgresql"]:
        raise ValueError("Штатные плейбуки ожидают имя primary-ноды pam-postgresql-01")
    variables = inventory.get("_meta", {}).get("hostvars", {})
    issuers = groups["pam_cert_issuer"]
    if len(issuers) != 1 or variables.get(next(iter(issuers)), {}).get("ansible_connection") != "local":
        raise ValueError("В штатном HA нужен один локальный pam_cert_issuer на управляющей машине")
    nodes = {}
    for group in (*APP_GROUPS, *INFRA_GROUPS):
        if group in omitted:
            continue
        for name in groups[group]:
            values = variables.get(name, {})
            address = values.get("ansible_host", name)
            if values.get("ansible_connection", "ssh") not in ("ssh", "paramiko") or not valid_host(address):
                raise ValueError(f"{name}: требуется удалённый SSH-хост с корректным именем")
            node_port = int(values.get("ansible_port", 22))
            if not 1 <= node_port <= 65535:
                raise ValueError(f"{name}: недопустимый SSH-порт")
            nodes.setdefault((address, node_port), set()).add(group)
    if sum("pam_main" in roles for roles in nodes.values()) < 2:
        raise ValueError("Для кластерного HA укажите минимум два разных хоста pam_main")
    main_name = min(groups["pam_main"])
    values = variables.get(main_name, {})
    domain = values.get("pam_domain_name", "")
    balance = balance_config.get("address", values.get("lb_extarnal_pam", ""))
    if not valid_host(domain) or "." not in domain or not valid_host(balance):
        raise ValueError("Укажите DNS-имя PAM и адрес балансировщика в group_vars/all")
    return nodes, domain, balance


def check_node(address, node_port, groups, args, log):
    app = bool(groups.intersection(APP_GROUPS))
    node = SimpleNamespace(
        host=address, port=node_port, identity=getattr(args, "identity", None), known_hosts=args.known_hosts,
        user=args.user, role="ha-app" if app else "ha-infra", directory="/",
        askpass_dir=getattr(args, "askpass_dir", None),
    )
    facts = probe(node)
    problems = check_facts(facts, node.role)
    if problems:
        raise ValueError(f"{address}: " + ". ".join(problems))
    system = facts.get("id", "")
    if system == "astra" and facts.get("version_id", "").startswith("1.8"):
        os_family = "astra"
    elif system in ("altlinux", "alt", "altsp"):
        os_family = "alt"
    else:
        raise ValueError(f"{address}: пакет HA содержит системные роли для Astra 1.8 и ALT")
    requirements = OS_PACKAGES[os_family]
    packages = set()
    if app:
        packages.update(requirements["docker"])
    if "pam_main" in groups:
        packages.update(requirements["nfs_client"])
        packages.add("haproxy")
    if "pam_external_lb" in groups:
        packages.add("haproxy")
    if "pam_nfs" in groups:
        packages.update(requirements["storage"])
    if "pam_postgresql" in groups:
        packages.update(requirements["postgres"])
    if packages:
        query = ["dpkg-query", "-W", "-f=${db:Status-Abbrev}\n", *sorted(packages)] if os_family == "astra" else ["rpm", "-q", *sorted(packages)]
        result = run_logged(
            ssh_command(node, shlex.join(query)), log,
            f"{address}: проверьте наличие офлайн-пакетов {', '.join(sorted(packages))}",
            timeout=60, capture=True, env=ssh_environment(node),
        )
        if os_family == "astra" and any(not row.startswith("ii") for row in result.decode().splitlines()):
            raise ValueError(f"{address}: часть требуемых системных пакетов не установлена")
    if app:
        clean_host = (
            "set -eu; test -d /run/systemd/system; "
            "units=$(systemctl list-unit-files --no-legend --no-pager "
            "control.service web-auth.service web-api.service worker-ssh.service); "
            "test -z \"$units\""
        )
        run_logged(ssh_command(node, clean_host), log,
                   f"{address}: нужен подготовленный systemd-хост без уже настроенного экземпляра PAM",
                   timeout=45, env=ssh_environment(node))
    return node if app else None


def load_nodes(tree, nodes, images, aliases, log):
    for node in nodes:
        for image, name in images.items():
            with (tree / name).open("rb") as binary:
                run_logged(
                    ssh_command(node, "sudo -n docker load"), log,
                    f"{node.host}: не удалось передать и загрузить {image}",
                    source=binary, timeout=900, env=ssh_environment(node),
                )
        for alias, original in aliases.items():
            run_logged(
                ssh_command(node, shlex.join(("sudo", "-n", "docker", "tag", original, alias))),
                log, f"{node.host}: не удалось присвоить тег {alias}", env=ssh_environment(node),
            )


def run_playbooks(tree, environment, deployer, args, domain, balance, log, steps):
    for state_dir in ("terraformstates/state", "terraformstates/key", "certs", "vault_token"):
        (environment / "files" / state_dir).mkdir(parents=True, exist_ok=True)
    askpass = getattr(args, "askpass_dir", None)
    ssh_options = PASSWORD_SSH_OPTIONS if askpass is not None else KEY_SSH_OPTIONS
    ssh_options += ("StrictHostKeyChecking=yes", "GlobalKnownHostsFile=/dev/null", "UserKnownHostsFile=/pam-known-hosts")
    env = {
        "ansible_user": args.user,
        "ansible_ssh_common_args": shlex.join(("-F", "/dev/null", *(v for option in ssh_options for v in ("-o", option)))),
        "update_package_repo_cache": False,
        "postgres_drop_default_cluster": False,
        "pam_docker_registry": "localhost",
        "pam_base_docker_registry": "localhost",
        "pam_custom_docker_registry": "localhost",
        "pam_custom_external_docker_registry": "localhost",
    }
    mounts = ["--mount", f"type=bind,source={args.known_hosts},target=/pam-known-hosts,readonly"]
    if askpass is None:
        env["ansible_ssh_private_key_file"] = "/pam-identity"
        mounts.extend(["--mount", f"type=bind,source={args.identity},target=/pam-identity,readonly"])
    else:
        mounts.extend([
            "--mount", f"type=bind,source={askpass},target=/pam-ssh,readonly",
            "-e", "SSH_ASKPASS=/pam-ssh/askpass", "-e", "SSH_ASKPASS_REQUIRE=force",
        ])
    for phase, playbook, flags in steps:
        run, image = docker_runner(tree, deployer)
        run.extend(mounts)
        if phase == "pam":
            for source, target in (
                ("terraformstates/state", "/bpam/volumes/state"),
                ("terraformstates/key", "/bpam/volumes/keys"),
                ("certs", "/bpam/volumes/certs"),
                ("vault_token", "/vault/unseal"),
            ):
                run.extend(["--mount", f"type=bind,source={environment / 'files' / source},target={target}"])
            run.extend(["--add-host", f"{domain}:{balance}", "--add-host", f"vault.{domain}:{balance}"])
        external = ["--extra-vars", "@hosts/site/external.yml"] if (environment / "external.yml").is_file() else []
        print(f"HA · {phase}", file=sys.stderr, flush=True)
        run_logged(
            [*run, "--entrypoint", "ansible-playbook", image, "-i", "hosts/site/inventory",
             "--become", "--connection", "ssh", "--extra-vars", json.dumps(env), *external, *flags,
             f"plays/{playbook}"],
            log, f"HA: плейбук {phase} завершился с ошибкой", timeout=1800,
        )


def validate_ha_target(args):
    if not args.check_only:
        if args.site is None:
            raise ValueError("Для запуска HA укажите --site")
        validate_ssh_access(args)
        settings = args.site.resolve(strict=True) / "inventory" / "group_vars" / "all"
        for name in ("00-all.yml", "01_sensetive.yml"):
            if not (settings / name).is_file():
                raise ValueError(f"В --site укажите настройки площадки в inventory/group_vars/all/{name}")
        return settings


VAULT_HA_SCRIPT = r"""
import json
import ssl
import sys
from pathlib import Path
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

host, mount, key = sys.argv[1:]
files = Path("/opt/pam/hosts/site/files")
token = json.loads((files / "vault_token/init.keys").read_text())["root_token"]
tls = ssl.create_default_context(cafile=str(files / "certs/ca_cert.pem"))
opener = build_opener(ProxyHandler({}), HTTPSHandler(context=tls), NoRedirect())

def request(path, data=None, read=False):
    headers = {"Content-Type": "application/json", "X-Vault-Token": token}
    with opener.open(Request(f"https://{host}/v1/{path}", data=data, headers=headers), timeout=12) as result:
        if read:
            return json.load(result)

mounts = request("sys/mounts", read=True)
existing = mounts.get("data", mounts).get(mount + "/")
if existing is None:
    request(f"sys/mounts/{mount}", b'{"type":"kv","options":{"version":"2"}}')
elif existing.get("type") != "kv" or existing.get("options", {}).get("version") != "2":
    sys.exit(1)
request(f"{mount}/data/{key}", sys.stdin.buffer.read())
"""


def save_ha_vault(tree, deployer, domain, balance, payload):
    run, image = docker_runner(tree, deployer)
    hostname = f"vault.{domain}"
    command = [*run, "-i", "--add-host", f"{hostname}:{balance}", "--entrypoint", "python3",
               image, "-c", VAULT_HA_SCRIPT, hostname, VAULT_MOUNT, VAULT_KEY]
    subprocess.run(command, input=payload, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=60, check=True)


def install_ha(args, config=None, storage=None, progress=lambda percent, message: None):
    if config is None:
        config = read_install_config(args.config)
    plan = wizard_plan("ha", config, args.check_only)
    custom = [name for name, profile in plan["services"].items() if profile["source"] in ("existing", "provided")]
    pending = plan["activation_pending"]
    if pending:
        raise ValueError(". ".join(pending))
    settings = validate_ha_target(args)
    tree = args.output.parent.resolve(strict=True) / args.output.name
    progress(10, "Распаковываю HA…")
    result = materialize(args.bundle, "ha", tree)
    if not args.check_only:
        template = tree / "hosts/example/inventory/group_vars/all/01_sensetive.yml"
        if (settings / template.name).read_bytes() == template.read_bytes():
            raise ValueError("В настройках площадки остались штатные примеры секретов")
    environment = copy_site(tree, args.site.resolve(strict=True) if args.site else None)
    configure_external_ha(tree, environment, config)
    steps = []
    if (tree / "plays/external-trust.yml").is_file():
        steps.append(("external-trust", "external-trust.yml", ()))
    if (tree / "plays/external-services.yml").is_file():
        steps.append(("external-services", "external-services.yml", ()))
    if existing(config["kafka"]):
        steps.append(("external-kafka", "external-kafka.yml", ()))
    external_postgres = existing(config["postgresql"])
    balance_config = config["load_balancer"]
    skip = {"postgresql", "postgresql-init"} if external_postgres else set()
    if existing(balance_config):
        skip.add("load-balancer")
    steps.extend(step for step in STEPS if step[0] not in skip)
    progress(30, "Проверяю состав поставки HA…")
    deployer, controller, images, aliases = image_plan(args.bundle, tree, config)
    result.update(directory=str(tree), image_count=len(images), aliases=aliases, checks_only=args.check_only,
                  parameters_to_connect=custom)
    fd = os.open(tree / "install-ha.log", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as log, ssh_session(args):
        run_logged(["docker", "load", "--input", str(tree / controller)], log,
                   "Не удалось загрузить HA-деплоер", timeout=900)
        run, image = docker_runner(tree, deployer, offline=True)
        raw = run_logged(
            [*run, "--entrypoint", "ansible-inventory", image, "-i", "hosts/site/inventory", "--list"],
            log, "Не удалось прочитать inventory HA", capture=True,
        )
        nodes, domain, balance = inventory_groups(json.loads(raw), config)
        result.update(nodes=len(nodes), main_nodes=sum("pam_main" in group for group in nodes.values()),
                      phases=[phase for phase, _, _ in steps], portal=f"https://{domain}/")
        if args.check_only:
            external = ["--extra-vars", "@hosts/site/external.yml"] if (environment / "external.yml").is_file() else []
            for phase, playbook, flags in steps:
                run_logged(
                    [*run, "--entrypoint", "ansible-playbook", image, "-i", "hosts/site/inventory",
                     "--syntax-check", *external, *flags, f"plays/{playbook}"],
                    log, f"Не прошла синтаксическая проверка {phase}",
                )
            return result
        balance = socket.getaddrinfo(balance, 443, type=socket.SOCK_STREAM)[0][4][0]
        apps = []
        for (address, node_port), roles in nodes.items():
            node = check_node(address, node_port, roles, args, log)
            if node is not None:
                apps.append(node)
        progress(50, "Загружаю образы на узлы…")
        load_nodes(tree, apps, images, aliases, log)
        progress(70, "Выполняю плейбуки HA…")
        run_playbooks(tree, environment, deployer, args, domain, balance, log, steps)
        run, image = docker_runner(tree, deployer)
        tls_args = ["-k"]
        if existing(balance_config):
            # External LB uses TCP passthrough to the PAM frontend.
            ca = balance_config.get("ca_certificate", environment / "files/certs/ca_cert.pem")
            run.extend(["--mount", f"type=bind,source={ca},target=/pam-lb-ca.pem,readonly"])
            tls_args = ["--cacert", "/pam-lb-ca.pem"]
        for path in ("/", "/auth/realms/pam/.well-known/openid-configuration"):
            run_logged(
                [*run, "--add-host", f"{domain}:{balance}", "--entrypoint", "curl", image,
                 "-fsS", *tls_args, "--connect-timeout", "6", "--max-time", "10",
                 "--retry", "12", "--retry-delay", "3", f"https://{domain}{path}"],
                log, "Портал HA не прошёл проверку через балансировщик", timeout=210,
            )
    result.update(save_configuration(
        storage, config, "ha", result["release"],
        lambda payload: save_ha_vault(tree, deployer, domain, balance, payload),
    ))
    return result
