#!/usr/bin/env python3
"""Prepare a loopback-only AIO lab from the PAM 2.7.2 Compose model."""
import argparse
import errno
import json
import os
from pathlib import Path
import socket
import sys

PROJECT = "pam-aio-local"
HOST = "pam.localhost"
ROUTES = {
    "web-site": f"Host(`{HOST}`)",
    "web-api": f"Host(`{HOST}`) && PathPrefix(`/api/`)",
    "web-auth": f"Host(`{HOST}`) && (PathPrefix(`/auth/`) || PathPrefix(`/kc/`))",
}


def write_private_json(path, value):
    descriptor = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as output:
        os.fchmod(output.fileno(), 0o600)
        json.dump(value, output, ensure_ascii=False, indent=2)
        output.write("\n")


def free_local_port(preferred, *, exact=False, reserved=()):
    with socket.socket() as listener:
        if preferred not in reserved:
            try:
                listener.bind(("127.0.0.1", preferred))
                return preferred
            except OSError as error:
                if error.errno != errno.EADDRINUSE:
                    raise
                if exact:
                    raise ValueError(f"Порт {preferred} занят. Укажите свободный порт или оставьте поле пустым.") from error
        listener.bind(("127.0.0.1", 0))
        candidate = listener.getsockname()[1]
        if candidate in reserved:
            return free_local_port(preferred, reserved=reserved)
        return candidate


def prepare(root, port, project=PROJECT, compose=None):
    if compose is None:
        compose = json.loads((root / "stock.local.json").read_text())
    services = compose["services"]
    web_auth = services["web-auth"]["environment"]
    if web_auth["KC_HOSTNAME"] != f"https://{HOST}/auth/":
        raise ValueError(f"Модель должна быть подготовлена с VIRTUAL_HOST={HOST}")
    expected = {"worker-rdp-ctl", "worker-rdp-proxy", "worker-ssh",
                "kafka-connect", "rsyslog", "event-sender", "vault-audit"}
    if expected - services.keys():
        raise ValueError("Для локального стенда нужен полный профиль all")
    tcp_ports = {
        "ssh": ("worker-ssh", int(services["worker-ssh"]["environment"]["SERVICE_PORT"])),
        "rdp": ("worker-rdp-proxy", int(services["worker-rdp-ctl"]["environment"]["RDPCTL_RDP_NATIVE_PORT"])),
    }
    external = any(service.startswith("external-") for service in services) or "kafka" not in services
    compose["name"] = project
    compose["networks"] = {
        "default": {"name": f"{project}_default", "internal": not external},
        "ingress": {
            "name": f"{project}_ingress",
            "driver_opts": {"com.docker.network.bridge.enable_ip_masquerade": "false"},
        },
    }
    for name in compose["volumes"]:
        compose["volumes"][name] = {"name": f"{project}_{name}"}
    published_ports = {port}
    worker_ports = {}
    for name, service in services.items():
        service.pop("ports", None)
        service["platform"] = "linux/amd64"
        service["pull_policy"] = "never"
        if set(service.get("networks") or ()) - {"default"}:
            raise ValueError(f"{name}: ожидалась только изолированная сеть default")
        if name in ("worker-ssh", "worker-rdp-proxy"):
            service.pop("network_mode", None)
            service["networks"] = {"default": None}
        if name == "worker-ssh":
            # The stock host-mode worker resolves Control through the host's loopback.
            service.pop("extra_hosts", None)
        if name == "minio" and any("--certs-dir=" in arg for arg in service.get("command", [])):
            service.setdefault("depends_on", {})["terraform-certs"] = {"condition": "service_completed_successfully"}
        if name == "traefik":
            service.pop("network_mode", None)
            service.pop("labels", None)
            service["networks"] = {"default": None, "ingress": {"gw_priority": 1}}
            service["ports"] = [{"host_ip": "127.0.0.1", "target": 443, "published": str(port)}]
            service["volumes"] = [
                mount for mount in service["volumes"] if mount["target"] != "/run/docker.sock"
            ]
            service["command"] = [
                argument for argument in service["command"]
                if not argument.lower().startswith(("--providers.docker", "--api"))
            ]
            service["depends_on"] = {
                "terraform-certs": {"condition": "service_completed_successfully"}
            }
            for entrypoint, (_, target_port) in tcp_ports.items():
                published = free_local_port(target_port, reserved=published_ports)
                published_ports.add(published)
                worker_ports[entrypoint] = published
                service["ports"].append(
                    {"host_ip": "127.0.0.1", "target": target_port, "published": str(published)}
                )
                service["command"].append(f"--entryPoints.{entrypoint}.address=:{target_port}")
        if service.get("network_mode") or service.get("privileged") or service.get("devices"):
            raise ValueError(f"{name}: конфигурация требует доступа к хосту")
        for mount in service.get("volumes", []):
            if mount["type"] == "bind" and not Path(mount["source"]).resolve().is_relative_to(root):
                raise ValueError(f"{name}: bind mount находится вне каталога стенда")
    if port != 443:
        web_auth["KC_HOSTNAME"] = f"https://{HOST}:{port}/auth/"
    routers = {}
    backends = {}
    rules = dict(ROUTES)
    for name in ("worker-ssh", "worker-rdp-ctl"):
        rules[name] = next(
            rule for key, rule in services[name]["labels"].items()
            if ".routers." in key and key.endswith(".rule")
        )
    for name, rule in rules.items():
        labels = services[name]["labels"]
        target = next(
            (value for key, value in labels.items() if key.endswith(".loadbalancer.server.port")),
            None,
        )
        if target is None and name == "worker-rdp-ctl":
            target = services[name]["environment"].get("RDPCTL_WS_AUDIT_PORT")
        if not target:
            raise ValueError(f"В профиле AIO отсутствует порт HTTP-сервиса {name}")
        routers[name] = {
            "rule": rule, "entryPoints": ["https"], "service": name, "tls": {},
        }
        backend = {"servers": [{"url": f"http://{name}:{target}"}]}
        if name == "web-auth" and web_auth.get("KC_HTTPS_CERTIFICATE_FILE"):
            backend = {"servers": [{"url": f"https://keycloak.{HOST}:{target}"}],
                       "serversTransport": "pam-keycloak@file"}
        backends[name] = {"loadBalancer": backend}
    routers["web-auth"]["middlewares"] = ["auth-prefix"]
    dynamic = {
        "http": {
            "routers": routers,
            "services": backends,
            "middlewares": {
                "auth-prefix": {"replacePathRegex": {"regex": "^/(kc|auth)/(.*)", "replacement": "/$2"}}
            },
        },
        "tcp": {
            "routers": {
                name: {"entryPoints": [name], "rule": "HostSNI(`*`)", "service": name}
                for name in tcp_ports
            },
            "services": {
                name: {"loadBalancer": {"servers": [{"address": f"{service}:{port}"}]}}
                for name, (service, port) in tcp_ports.items()
            },
        },
    }
    # Traefik's file provider discovers YAML files. JSON is a valid YAML document.
    write_private_json(root / "volumes/traefik/etc/traefik/dynamic/010-local.yml", dynamic)
    write_private_json(root / "lab.compose.json", compose)
    return worker_ports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--port", type=int, default=443)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Недопустимый порт")
    try:
        prepare(args.directory.resolve(strict=True), args.port)
    except (OSError, ValueError, KeyError, StopIteration) as error:
        print(f"Не удалось подготовить стенд: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
