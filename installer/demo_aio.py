#!/usr/bin/env python3
"""A local user-controlled AIO trial on Docker Desktop."""
import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import pkgutil
from pathlib import Path
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from urllib.error import URLError
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener
import zipfile

from catalog import catalog_dir, catalog_page, discover, variants
from aio import CONNECT_PROBE, VAULT_COMPOSE_RUN, configure, install_aio, store_credentials, validate_portal_domain
from config_storage import save_configuration, storage_options
from external_aio import configure_external_aio
from ha_site import BUNDLED_FIELDS, EXTERNAL_EVENTS_LABEL, PLACEMENT_HINT, REGISTRY_HINT, FIELDS, SECRET_FIELDS, site_model
from ha import install_ha, validate_ha_target
from image_cache import load_command
from install_config import config_template, port, require_text, upgrade_plan, use_portal_certificate, wizard_plan
from local_aio import HOST, free_local_port, prepare, write_private_json
from maintenance import local_lock, maintain, target_name
from payload import inspect_bundle, load_manifest, materialize, native_archive
from preflight import validate_host_target
from wizard_config import configuration

PROFILE = "all"
WIZARD_BODY_LIMIT = 1024 * 1024
TOPOLOGIES = ("local", "aio", "ha")


def deployment_target(topology, check_only, values, trial, config=None):
    if not isinstance(values, dict):
        raise ValueError("Укажите параметры площадки")
    target = SimpleNamespace(bundle=trial.bundle, check_only=check_only, companion=getattr(trial, "companion", None))
    if topology == "local":
        target.port = port(values.get("port", trial.port), "Порт портала")
        if target.port == trial.wizard_port:
            raise ValueError("Для мастера и портала нужны разные порты")
        target.port = free_local_port(target.port, exact="port" in values)
        return target

    def field(name):
        return require_text(values, name, "площадка").strip()

    def path(name):
        return Path(field(name)).expanduser()

    if not check_only:
        target.user = field("user")
        authentication = values.get("authentication", "key")
        if authentication == "password":
            target.ssh_password = values.get("ssh_password", "")
        elif authentication == "key":
            target.identity = path("identity")
        else:
            raise ValueError("Выберите способ входа по SSH")
        target.known_hosts = path("known_hosts") if values.get("known_hosts") else None
    if topology == "aio":
        target.domain = field("domain")
        target.host = field("host")
        target.port = port(values.get("port", 22), "SSH")
        target.directory = field("directory")
        target.credentials_out = path("credentials_out")
        target.profile = PROFILE
        validate_portal_domain(target.domain)
        validate_host_target(target)
    else:
        target.output = path("output")
        target.ha_fingerprints = values.get("ha_fingerprints", "")
        target.site = path("site") if values.get("site") else None
        if not target.site:
            site_model(values, config)
            for key in (*FIELDS, "ha_secrets"):
                if key in values:
                    setattr(target, key, values[key])
        validate_ha_target(target)
    return target


def stock_config(tree, project, log):
    command = [
        "docker", "compose", "-p", project,
        "-f", f"compose/stacks/{PROFILE}.compose.yml",
        "-f", f"compose/overlays/{PROFILE}.compose.yml",
        "--env-file", "envs/.env", "--env-file", f"envs/stacks/{PROFILE}.env",
        "--env-file", f"envs/overlays/{PROFILE}.env", "--env-file", ".env",
    ]
    if (tree / "compose/external.compose.yml").is_file():
        command.extend(["-f", "compose/external.compose.yml"])
    command.extend(["config", "--format", "json"])
    clean_env = {
        key: value for key, value in os.environ.items()
        if key in ("PATH", "HOME", "DOCKER_CONFIG", "DOCKER_CONTEXT", "DOCKER_HOST")
    }
    clean_env["COMPOSE_PROJECT_NAME"] = project
    result = subprocess.run(
        command, cwd=tree, env=clean_env, stdout=subprocess.PIPE, stderr=log, check=True, timeout=30
    )
    return json.loads(result.stdout)


def image_files(bundle, model):
    tags = {service["image"] for service in model["services"].values()}
    with zipfile.ZipFile(bundle) as archive:
        manifest = load_manifest(archive)
        files = manifest["modes"]["aio"]["files"]
    images = {
        metadata["image"]: name
        for name, metadata in files.items()
        if metadata.get("platform") == "linux/amd64" and metadata.get("image") in tags
    }
    if tags - images.keys():
        raise ValueError(f"В поставке отсутствуют Docker-образы: {', '.join(sorted(tags - images.keys()))}")
    return sorted(set(images.values()))


def wait_for_portal(port):
    # The fresh lab uses its own self-signed certificate. Requests stay on loopback.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))
    host = HOST if port == 443 else f"{HOST}:{port}"
    urls = ("/", "/auth/realms/pam/.well-known/openid-configuration")
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            for path in urls:
                with opener.open(
                    Request(f"https://127.0.0.1:{port}{path}", headers={"Host": host}), timeout=4
                ) as response:
                    if response.status != 200:
                        raise ValueError("Шлюз ещё не готов")
            return f"https://{host}/"
        except (URLError, OSError, ValueError):
            time.sleep(3)
    raise ValueError("Контейнеры запущены, но портал или Keycloak не ответили через localhost")


def compose_status(compose_file):
    output = subprocess.check_output(
        ["docker", "compose", "-f", str(compose_file), "ps", "-a", "--format", "json"],
        text=True, timeout=20,
    )
    if output.lstrip().startswith("["):
        return json.loads(output)
    return [json.loads(line) for line in output.splitlines() if line.strip()]


def wait_for_services(compose_file):
    services = json.loads(compose_file.read_text())["services"]
    deadline = time.monotonic() + 600
    while True:
        rows = {row["Service"]: row for row in compose_status(compose_file)}
        pending = []
        for name, config in services.items():
            row = rows.get(name, {})
            state = row.get("State")
            if config.get("restart", "no") == "no":
                if state == "exited" and row.get("ExitCode") == 0:
                    continue
                if state == "exited":
                    raise ValueError(f"{name} завершился с кодом {row.get('ExitCode')}")
            elif state == "running" and (
                "healthcheck" not in config or row.get("Health") == "healthy"
            ):
                continue
            pending.append(name)
        if not pending:
            creator = services["kafka-connect-connector-creator"]["command"]
            probe = subprocess.run(
                ["docker", "compose", "-f", str(compose_file), "exec", "-T",
                 "kafka-connect", "python3", "-c", CONNECT_PROBE],
                input=json.dumps(creator), text=True, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=20,
            )
            if probe.returncode:
                pending.append("задачи Debezium")
            else:
                vault = subprocess.run(
                    ["docker", "compose", "-f", str(compose_file), "exec", "-T",
                     "vault", "vault", "status"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20,
                )
                if vault.returncode == 0:
                    return
                pending.append("разблокировка Vault")
        if time.monotonic() >= deadline:
            raise ValueError("Сервисы не прошли проверку готовности: " + ", ".join(pending))
        time.sleep(3)


class Trial:
    def __init__(self, bundle, port, resume=None, wizard_port=None, on_status=None, retry_from=None, summary=None):
        self.bundle = bundle
        self.port = port
        self.wizard_port = wizard_port
        self.on_status = on_status
        self.retry_settings = None
        self.project = f"pam-aio-demo-{secrets.token_hex(4)}"
        scratch = "/private/tmp" if sys.platform == "darwin" else None
        self.root = resume or retry_from or Path(tempfile.mkdtemp(prefix="pam-aio-demo-", dir=scratch))
        summary = summary or inspect_bundle(bundle)
        self.state = {
            "release": summary["release"],
            "modes": list(summary["modes"]),
            "ha_fields": FIELDS, "ha_bundled_fields": BUNDLED_FIELDS,
            "ha_external_events": EXTERNAL_EVENTS_LABEL, "ha_placement_hint": PLACEMENT_HINT, "ha_registry_hint": REGISTRY_HINT,
            "ha_secrets": SECRET_FIELDS,
            "pam_port": port,
            "progress": 0,
            "can_continue": False,
            "phase": "idle",
            "message": "Дистрибутив готов. Установка начнётся по кнопке.",
        }
        self.lock = threading.Lock()
        self.maintenance_lock = threading.Lock()
        self.state["local_directory"] = str(self.root / "deployment")
        self.installed_target = self.state["local_directory"] if resume else None
        if retry_from is not None:
            model = json.loads((retry_from / "deployment/lab.compose.json").read_text())
            self.project = model["name"]
            self.port = int(next(p["published"] for p in model["services"]["traefik"]["ports"] if int(p["target"]) == 443))
            self.installed_target = self.state["local_directory"]
            self.state.update(phase="error", can_continue=True, pam_port=self.port, progress=65,
                              message=f"Предыдущий запуск остановился. Журнал: {self.root / 'install.log'}")
        if resume is not None:
            compose_file = self.root / "deployment" / "lab.compose.json"
            self.project = json.loads(compose_file.read_text())["name"]
            credentials = json.loads((self.root / "credentials.json").read_text())
            self.update("running", "Проверяю воркеры и завершение настройки событий…")
            threading.Thread(
                target=self.resume, args=(compose_file, credentials), daemon=True
            ).start()

    def update(self, phase, message, **details):
        with self.lock:
            if phase == "ready":
                details.update(progress=100, can_continue=False)
            self.state.update(phase=phase, message=message, **details)
            percent = self.state["progress"]
        if self.on_status is not None:
            self.on_status(f"{percent}% · {message}")

    def progress(self, percent, message):
        self.update("running", message, progress=percent)

    def start(self, topology, target, payload, storage):
        with self.lock:
            if self.state["phase"] not in ("idle", "removed", "error") or self.maintenance_lock.locked():
                return False
            if self.state["phase"] != "idle":
                self.state["previous_directory"] = self.installed_target
                self.retry_settings = None
                for key in ("credentials_file", "directory", "configuration_file", "vault_configuration", "configuration_warnings", "worker_ports"):
                    self.state.pop(key, None)
                self.root = Path(tempfile.mkdtemp(prefix="pam-aio-demo-", dir=self.root.parent))
                self.project = f"pam-aio-demo-{secrets.token_hex(4)}"
                self.state["local_directory"] = str(self.root / "deployment")
            if topology == "local":
                self.installed_target = self.state["local_directory"]
            elif topology == "aio":
                self.installed_target = target_name(target)
            self.state.update(phase="running", can_continue=False, progress=1, message="Проверяю площадку и готовлю дистрибутив…")
        threading.Thread(target=self.run, args=(topology, target, payload, storage), daemon=True).start()
        return True

    def run(self, topology, target, payload, storage):
        try:
            with configuration(payload, self.root) as config:
                pending = wizard_plan(topology, config, target.check_only)["activation_pending"]
                if pending:
                    raise ValueError(". ".join(pending))
                if topology == "local":
                    self.port = target.port
                    self.update("running", f"Готовлю стенд на HTTPS-порту {self.port}…", pam_port=self.port)
                    self.install(config, storage)
                    if self.state["phase"] == "error" and self.state["can_continue"] and (storage.directory or storage.vault):
                        self.retry_settings = (payload.copy(), storage)
                    return
                if topology == "aio":
                    result = install_aio(target, config, storage, self.progress)
                    message = "Установка AIO завершена."
                else:
                    result = install_ha(target, config, storage, self.progress)
                    if target.check_only:
                        self.update("ready", "Локальная проверка HA завершена.", directory=result["directory"])
                        return
                    message = "Установка HA завершена."
                details = {
                    key: result[key]
                    for key in ("portal", "credentials_file", "directory", "configuration_file",
                                "vault_configuration", "configuration_warnings")
                    if key in result
                }
                self.update("ready", message, **details)
        except (OSError, EOFError, ValueError, KeyError, TypeError, zipfile.BadZipFile,
                subprocess.SubprocessError) as error:
            detail = str(error) if isinstance(error, ValueError) else "Проверьте параметры и журнал установки."
            self.update("error", detail)
        finally:
            if hasattr(target, "ssh_password"):
                del target.ssh_password
            payload.clear()

    def install(self, config, storage=None):
        with local_lock(self.root):
            self.install_local(config, storage)

    def install_local(self, config, storage):
        tree = self.root / "deployment"
        log_path = self.root / "install.log"
        try:
            with log_path.open("xb") as log:
                os.fchmod(log.fileno(), 0o600)
                subprocess.run(
                    ["docker", "info", "--format", "{{.OSType}}"],
                    stdout=log, stderr=log, check=True, timeout=20,
                )
                self.progress(5, "Распаковываю дистрибутив…")
                materialize(self.bundle, "aio", tree)
                self.progress(20, "Настраиваю сервисы…")
                credentials = configure(tree, HOST, PROFILE)
                use_portal_certificate(tree, config["tls"])
                configure_external_aio(tree, PROFILE, config)
                store_credentials(self.root / "credentials.json", credentials)
                model = stock_config(tree, self.project, log)
                write_private_json(tree / "stock.local.json", model)
                worker_ports = prepare(tree, self.port, self.project)
                self.update("running", "Подготовлены порты стенда", worker_ports=worker_ports)
                images = (sorted((tree / "images").glob("*.tar.gz")) if native_archive(self.bundle)
                          else image_files(self.bundle, model))
                for index, name in enumerate(images, start=1):
                    self.progress(25 + 40 * (index - 1) // len(images), f"Проверяю образы дистрибутива · {index} из {len(images)}")
                    subprocess.run(
                        ["sh", "-ec", load_command(tree / name), "pam-load-image", str(tree / name)],
                        stdout=log, stderr=log, check=True, timeout=240,
                    )
                self.compose_up(tree, log)
            self.confirm_ready(tree / "lab.compose.json", credentials, storage, config)
        except (OSError, EOFError, ValueError, KeyError, zipfile.BadZipFile,
                subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            detail = str(error) if isinstance(error, ValueError) else "Подробности записаны в журнал."
            self.update("error", f"Установка остановилась. {detail} {log_path}")

    def compose_up(self, tree, log, retry=False):
        self.update("running", "Запускаю сервисы Compose…", progress=65, can_continue=True)
        cmd = ["docker", "compose", "-f", str(tree / "lab.compose.json"), "up", "-d",
               "--pull", "never", "--no-build"]
        if retry:
            cmd.append("--no-recreate")
        compose_file = tree / "lab.compose.json"
        total = len(json.loads(compose_file.read_text())["services"])
        deadline = time.monotonic() + 1200
        with subprocess.Popen(cmd, stdout=log, stderr=log) as process:
            try:
                while process.poll() is None:
                    try:
                        process.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        if time.monotonic() >= deadline:
                            raise ValueError("Истекло время запуска Compose")
                        try:
                            rows = compose_status(compose_file)
                        except (subprocess.SubprocessError, OSError, ValueError):
                            continue
                        started = len({row.get("Service") for row in rows
                                       if row.get("State") in ("running", "exited")})
                        self.progress(65 + min(19, 19 * started // total),
                                      f"Compose · запускались сервисы {started} из {total}")
                if process.returncode:
                    raise ValueError(f"Compose завершился с кодом {process.returncode}")
            finally:
                if process.poll() is None:
                    process.kill()

    def retry(self):
        with self.lock:
            if self.state["phase"] != "error" or not self.state["can_continue"] or self.maintenance_lock.locked():
                return False
            self.state.update(phase="running", progress=65, message="Продолжаю запуск сервисов…")
        threading.Thread(target=self.continue_local, daemon=True).start()
        return True

    def continue_local(self):
        tree = self.root / "deployment"
        try:
            with local_lock(self.root):
                credentials = json.loads((self.root / "credentials.json").read_text())
                with (self.root / "install.log").open("ab") as log:
                    self.compose_up(tree, log, retry=True)
                if self.retry_settings:
                    payload, storage = self.retry_settings
                    with configuration(payload, self.root) as config:
                        self.confirm_ready(tree / "lab.compose.json", credentials, storage, config)
                    self.retry_settings = None
                else:
                    self.confirm_ready(tree / "lab.compose.json", credentials)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            self.update("error", f"Повторный запуск остановился. {error}. Журнал: {self.root / 'install.log'}")

    def confirm_ready(self, compose_file, credentials, storage=None, config=None):
        self.progress(85, "Проверяю сервисы, Vault и коннекторы…")
        wait_for_services(compose_file)
        self.progress(95, "Проверяю доступность портала…")
        portal = wait_for_portal(self.port)
        def write_vault(payload):
            subprocess.run(
                ["docker", "compose", "-f", str(compose_file), *VAULT_COMPOSE_RUN],
                input=payload, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60, check=True,
            )
        saved = save_configuration(storage, config, "local", self.state["release"], write_vault)
        self.update("ready", "Полный AIO запущен. Портал, воркеры и сервисы событий готовы.",
                    portal=portal, **credentials, **saved)

    def resume(self, compose_file, credentials):
        try:
            self.confirm_ready(compose_file, credentials)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            self.update("error", f"Полный профиль не прошёл проверку. {error}")


def handler(trial, token_path, origin, html):
    class Handler(BaseHTTPRequestHandler):
        context = (trial, token_path)

        def log_message(self, _format, *args):
            pass

        def respond(self, status, content=b"", content_type="text/plain; charset=utf-8"):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'",
            )
            self.end_headers()
            self.wfile.write(content)

        def check_host(self):
            return self.headers.get("Host") == origin.removeprefix("http://")

        def respond_json(self, status, value):
            self.respond(status, json.dumps(value, ensure_ascii=False).encode(), "application/json; charset=utf-8")

        def request_config(self):
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 <= length <= WIZARD_BODY_LIMIT:
                raise ValueError("Параметры и файлы вместе превышают 1 МиБ")
            return json.loads(self.rfile.read(length)) if length else {}

        def do_GET(self):
            trial, token_path = self.context
            if not self.check_host():
                self.respond(HTTPStatus.NOT_FOUND)
            elif self.path == token_path:
                self.respond(HTTPStatus.OK, html, "text/html; charset=utf-8")
            elif self.path == token_path + "state":
                with trial.lock:
                    state = json.dumps(trial.state, ensure_ascii=False).encode()
                self.respond(HTTPStatus.OK, state, "application/json; charset=utf-8")
            elif self.path == token_path + "config-template":
                content = (json.dumps(config_template(), indent=2) + "\n").encode()
                self.respond(HTTPStatus.OK, content, "application/json; charset=utf-8")
            else:
                self.respond(HTTPStatus.NOT_FOUND)

        def maintenance(self, action):
            trial, token_path = self.context
            if not trial.maintenance_lock.acquire(blocking=False):
                self.respond_json(HTTPStatus.CONFLICT, {"error": "Уже выполняется операция обслуживания"})
                return
            try:
                with trial.lock:
                    if action == "uninstall" and trial.state["phase"] == "running":
                        raise ValueError("Дождитесь завершения установки")
                data = self.request_config()
                if not isinstance(data, dict):
                    raise ValueError("Укажите параметры инсталляции")
                directory = require_text(data, "directory", "площадка").strip()
                topology = data.get("topology")
                if topology not in ("local", "aio"):
                    raise ValueError("Обслуживание доступно для AIO")
                args = SimpleNamespace(directory=directory, host=None, confirm=data.get("confirm"))
                if topology == "aio":
                    args.host = require_text(data, "host", "SSH").strip()
                    args.user = require_text(data, "user", "SSH").strip()
                    args.port = port(data.get("port", 22), "SSH")
                    args.known_hosts = Path(data["known_hosts"]) if data.get("known_hosts") else None
                    if data.get("authentication") == "password":
                        args.ssh_password = data.get("ssh_password", "")
                    else:
                        args.identity = Path(require_text(data, "identity", "SSH"))
                if action == "logs":
                    with tempfile.TemporaryFile() as output:
                        maintain(args, action, output)
                        size = output.tell()
                        output.seek(0)
                        self.send_response(HTTPStatus.OK)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Disposition", 'attachment; filename="pam-10min.log"')
                        self.send_header("Cache-Control", "no-store")
                        self.send_header("Content-Length", str(size))
                        self.end_headers()
                        shutil.copyfileobj(output, self.wfile)
                else:
                    maintain(args, action, subprocess.DEVNULL)
                    if target_name(args) == trial.installed_target:
                        with trial.lock:
                            for key in ("portal", "username", "password"):
                                trial.state.pop(key, None)
                            trial.state.update(phase="removed", progress=0, can_continue=False, message="Инсталляция удалена.")
                    self.respond_json(HTTPStatus.OK, {"message": "Инсталляция удалена."})
            except (OSError, EOFError, ValueError, TypeError, subprocess.SubprocessError) as error:
                message = str(error) if isinstance(error, ValueError) else "Проверьте доступ к Docker, SSH и каталогу деплоя"
                self.respond_json(HTTPStatus.BAD_REQUEST, {"error": message})
            finally:
                trial.maintenance_lock.release()

        def do_POST(self):
            trial, token_path = self.context
            if (
                not self.check_host()
                or self.path not in [token_path + op for op in ("start", "plan", "logs", "uninstall", "retry")]
                or self.headers.get("Origin") != origin
            ):
                self.respond(HTTPStatus.FORBIDDEN)
                return
            try:
                if self.path == token_path + "retry":
                    if trial.retry():
                        self.respond_json(HTTPStatus.ACCEPTED, {})
                    else:
                        self.respond_json(HTTPStatus.CONFLICT, {"error": "Повторный запуск сейчас недоступен"})
                    return
                if self.path in (token_path + "logs", token_path + "uninstall"):
                    self.maintenance(self.path.rsplit("/", 1)[1])
                    return
                request = self.request_config()
                if not isinstance(request, dict):
                    raise ValueError("Некорректный запрос настройки установки")
                operation = request.pop("operation", "install")
                topology = request.pop("topology", "local")
                check_only = request.pop("check_only", False)
                values = request.pop("target", {})
                storage_values = request.pop("configuration_storage", {})
                if topology not in TOPOLOGIES or type(check_only) is not bool or check_only and topology != "ha":
                    raise ValueError("Выберите режим установки")
                if ("aio" if topology == "local" else topology) not in trial.state["modes"]:
                    raise ValueError(f"В дистрибутиве отсутствует режим {topology.upper()}")
                if trial.state.get("selected_mode", topology) != topology:
                    raise ValueError("Выберите вариант установки в каталоге поставок")
                if operation == "upgrade":
                    installed_release = request.pop("installed_release", None)
                    if check_only or values or storage_values or set(request) - {"config_path"}:
                        raise ValueError("Для подготовки обновления укажите текущую версию и, при наличии, сохранённый JSON")
                    with configuration(request, trial.root) as config:
                        plan = upgrade_plan(topology, installed_release, trial.state["release"], config if request else None)
                elif operation == "install":
                    with configuration(request, trial.root) as config:
                        plan = wizard_plan(topology, config, check_only)
                else:
                    raise ValueError("Выберите новую установку или обновление")
                if self.path == token_path + "start" and not plan["activation_pending"]:
                    if storage_values and (check_only or not request):
                        raise ValueError("Сохранение конфигурации доступно при установке с заданными настройками")
                    target = deployment_target(topology, check_only, values, trial, config)
                    storage = storage_options(storage_values)
            except (OSError, TypeError, ValueError) as error:
                message = str(error) if isinstance(error, ValueError) else "Не удалось проверить параметры и файлы"
                self.respond_json(HTTPStatus.BAD_REQUEST, {"error": message})
                return
            if self.path == token_path + "plan":
                self.respond_json(HTTPStatus.OK, plan)
            elif plan["activation_pending"]:
                self.respond_json(HTTPStatus.CONFLICT, plan)
            elif trial.start(topology, target, request, storage):
                self.respond_json(HTTPStatus.ACCEPTED, plan)
            else:
                self.respond_json(HTTPStatus.CONFLICT, {"error": "Эта установка уже запущена"})

    return Handler


def catalog_handler(directory, args, token_path, origin, html):
    kits, notes = discover(directory)
    landing = catalog_page(kits, notes)
    routes = {f"{token_path}{kit.key}/{mode}/": (kit, mode)
              for kit in kits if not kit.problem for mode in variants(kit)}
    sessions = {}
    lock = threading.Lock()

    class CatalogHandler(handler(None, token_path, origin, html)):
        def route(self, create=False):
            if not self.check_host():
                self.respond(HTTPStatus.NOT_FOUND)
                return False
            base = self.path if self.path.endswith("/") else self.path.rsplit("/", 1)[0] + "/"
            if base not in routes:
                self.respond(HTTPStatus.NOT_FOUND)
                return False
            with lock:
                if base not in sessions and create and self.path == base:
                    kit, mode = routes[base]
                    try:
                        summary = kit.verify()
                        trial = Trial(kit.archive, args.pam_port, wizard_port=args.wizard_port, summary=summary)
                    except (ValueError, KeyError, TypeError, OSError, EOFError, zipfile.BadZipFile) as error:
                        self.respond(HTTPStatus.BAD_REQUEST, f"Не удалось открыть комплект: {error}".encode())
                        return False
                    trial.companion = kit.companion
                    trial.state.update(selected_mode=mode, modes=[kit.mode])
                    sessions[base] = trial
                if base not in sessions:
                    self.respond(HTTPStatus.NOT_FOUND)
                    return False
                self.context = sessions[base], base
            return True

        def do_GET(self):
            if self.path == token_path and self.check_host():
                if len(routes) == 1 and len(kits) == 1 and not notes:
                    self.send_response(HTTPStatus.FOUND)
                    self.send_header("Location", next(iter(routes)))
                    self.end_headers()
                else:
                    self.respond(HTTPStatus.OK, landing, "text/html; charset=utf-8")
            elif self.route(create=True):
                super().do_GET()

        def do_POST(self):
            if self.route():
                super().do_POST()

    return CatalogHandler


def add_web_options(parser):
    parser.add_argument("bundle", type=Path, nargs="?", help="архив PAM; без архива открывается каталог поставок")
    parser.add_argument("--dist-dir", type=Path, help="каталог дистрибутивов (по умолчанию рядом с инсталлятором)")
    parser.add_argument("--wizard-port", type=int, default=18765)
    parser.add_argument("--pam-port", type=int, default=8443)
    recovery = parser.add_mutually_exclusive_group()
    recovery.add_argument("--retry-from", type=Path, help="продолжить подготовленный локальный стенд по кнопке")
    recovery.add_argument("--resume", type=Path, help="показать уже развернутый локальный стенд")
    parser.add_argument("--token-file", type=Path, help="сохранить прежнюю ссылку при перезапуске мастера")


def serve(args, parser):
    if any(not 1 <= port <= 65535 for port in (args.wizard_port, args.pam_port)):
        parser.error("Недопустимый порт")
    if args.wizard_port == args.pam_port:
        parser.error("Для мастера и портала нужны разные порты")
    resume = args.resume.resolve(strict=True) if args.resume is not None else None
    html = pkgutil.get_data("demo_aio", "demo/index.html")
    token = args.token_file.read_text().strip() if args.token_file else secrets.token_urlsafe(24)
    if not re.fullmatch(r"[a-zA-Z0-9_-]{32,64}", token):
        parser.error("Некорректный токен локального мастера")
    token_path = f"/{token}/"
    origin = f"http://127.0.0.1:{args.wizard_port}"
    if args.bundle:
        trial = Trial(args.bundle.resolve(strict=True), args.pam_port, resume, args.wizard_port, retry_from=args.retry_from.resolve(strict=True) if args.retry_from else None)
        request_handler = handler(trial, token_path, origin, html)
    else:
        if resume or args.retry_from:
            parser.error("Для продолжения укажите архив исходной установки")
        request_handler = catalog_handler(catalog_dir(args.dist_dir), args, token_path, origin, html)
    with ThreadingHTTPServer(("127.0.0.1", args.wizard_port), request_handler) as server:
        print(origin + token_path, flush=True)
        if args.bundle:
            print(f"Данные стенда: {trial.root}", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    add_web_options(parser)
    serve(parser.parse_args(), parser)
