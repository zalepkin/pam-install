#!/usr/bin/env python3
"""Read-only inventory of PAM release archives."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile

BLOCK = 1024 * 1024
METADATA_LIMIT = 256 * 1024
AIO_PROFILES = ("minimal", "minimal-noworkers", "workers", "all")
HA_REQUIRED = (
    "pam-deploy.sh",
    "plays/pam.yml",
    "hosts/example/inventory/inventory.yml",
    "hosts/example/inventory/group_vars/all/00-all.yml",
)


class DigestReader:
    def __init__(self, source):
        self.source = source
        self.digest = hashlib.sha256()

    def read(self, size):
        data = self.source.read(size)
        self.digest.update(data)
        return data


def member_path(name):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name:
        raise ValueError(f"Недопустимый путь в архиве: {name!r}")
    return path.as_posix()


def drain(stream):
    while stream.read(BLOCK):
        pass


def image_metadata(source):
    metadata = {}
    manifest = None
    buffered = io.BufferedReader(source, buffer_size=BLOCK)
    if buffered.peek(2).startswith(b"\x1f\x8b"):
        stream = gzip.GzipFile(fileobj=buffered)
    else:
        stream = buffered
    with stream:
        with tarfile.open(fileobj=stream, mode="r|", bufsize=BLOCK) as image:
            for entry in image:
                name = member_path(entry.name)
                if not entry.isfile():
                    continue
                is_manifest = name == "manifest.json"
                is_config_candidate = (
                    name.startswith(("blobs/sha256/", "sha256:")) or name.endswith(".json")
                )
                if not is_manifest and not (
                    is_config_candidate and entry.size <= METADATA_LIMIT
                ):
                    continue
                if entry.size > METADATA_LIMIT:
                    raise ValueError("Слишком большой manifest.json образа")
                data = image.extractfile(entry).read()
                if not is_manifest and not data.lstrip().startswith(b"{"):
                    continue
                try:
                    parsed = json.loads(data)
                except (UnicodeError, json.JSONDecodeError):
                    if is_manifest:
                        raise ValueError("Некорректный manifest.json образа") from None
                    continue
                if is_manifest:
                    manifest = parsed
                elif isinstance(parsed, dict) and parsed.get("architecture"):
                    system = parsed.get("os", "unknown")
                    arch = parsed["architecture"]
                    variant = parsed.get("variant")
                    metadata[name] = "/".join(filter(None, (system, arch, variant)))
        drain(stream)
    if not isinstance(manifest, list) or not manifest:
        raise ValueError("В образе не найден manifest.json формата docker save")
    records = []
    for entry in manifest:
        config = member_path(entry["Config"])
        platform = metadata.get(config)
        if not platform:
            raise ValueError(f"В образе не определена платформа для {config}")
        records.append({"tags": sorted(entry.get("RepoTags") or []), "platform": platform})
    return records


def render_image_refs(directory, profile, files):
    command = ["docker", "compose"]
    for path in files:
        command.extend(["-f", path])
    for env in (
        "envs/.env",
        f"envs/stacks/{profile}.env",
        f"envs/overlays/{profile}.env",
        ".env",
    ):
        command.extend(["--env-file", env])
    env = {"PATH": os.defpath}
    for key in ("PATH", "HOME", "DOCKER_CONFIG"):
        if key in os.environ:
            env[key] = os.environ[key]
    result = subprocess.run(
        [*command, "config", "--images"],
        cwd=directory,
        env=env,
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    if result.returncode:
        # Compose diagnostics may expand values from env files.
        missing_service = re.search(
            r'service "[a-z0-9_-]+" depends on undefined service "[a-z0-9_-]+"',
            result.stderr,
        )
        if missing_service:
            raise ValueError(missing_service.group())
        raise ValueError(f"docker compose config --images завершился с кодом {result.returncode}")
    return sorted(set(result.stdout.splitlines()))


def compare_images(directory, profile, files, tags):
    try:
        refs = render_image_refs(directory, profile, files)
        return {
            "images": refs,
            "missing_images": [ref for ref in refs if ref not in tags],
        }
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        return {"error": str(error)}


def required_files(mode):
    if mode == "ha":
        return set(HA_REQUIRED)
    files = {"Makefile", "envs/.env"}
    for profile in AIO_PROFILES:
        files.update(
            {
                f"compose/stacks/{profile}.compose.yml",
                f"compose/overlays/{profile}.compose.yml",
                f"envs/stacks/{profile}.env",
                f"envs/overlays/{profile}.env",
            }
        )
    return files


def audit(archive, mode, directory, compose, worker_overlay):
    paths = set()
    image_archives = []
    packages = []
    image_errors = []
    with archive.open("rb") as source:
        reader = DigestReader(source)
        with gzip.GzipFile(fileobj=reader) as stream:
            with tarfile.open(fileobj=stream, mode="r|", bufsize=BLOCK) as bundle:
                for entry in bundle:
                    name = member_path(entry.name)
                    if not (entry.isfile() or entry.isdir()):
                        raise ValueError(f"Неподдерживаемый тип записи: {name}")
                    if entry.isdir():
                        continue
                    if name in paths:
                        raise ValueError(f"Повторяющийся файл в архиве: {name}")
                    paths.add(name)
                    if name.startswith("images/") and name.endswith(".tar.gz"):
                        record = {"path": name, "bytes": entry.size}
                        try:
                            record["images"] = image_metadata(bundle.extractfile(entry))
                        except (OSError, EOFError, ValueError, tarfile.TarError, KeyError) as error:
                            image_errors.append(f"{name}: {error}")
                        image_archives.append(record)
                    elif name.endswith((".deb", ".rpm")):
                        packages.append(name)
                    elif mode == "aio" and compose and (
                        name.startswith(("compose/", "envs/")) or name == ".env"
                    ):
                        if entry.size > METADATA_LIMIT:
                            raise ValueError(f"Слишком большой файл конфигурации: {name}")
                        target = directory / name
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(bundle.extractfile(entry).read())
            drain(stream)
    tags = {}
    for record in image_archives:
        for image in record.get("images", []):
            for tag in image["tags"]:
                tags.setdefault(tag, set()).add(image["platform"])
    missing = sorted(required_files(mode) - paths)
    if not image_archives:
        image_errors.append("Не найдены архивы Docker-образов")
    report = {
        "mode": mode,
        "archive": archive.name,
        "sha256": reader.digest.hexdigest(),
        "missing_files": missing,
        "image_archives": image_archives,
        "image_errors": image_errors,
        "os_packages": sorted(packages),
    }
    if mode == "ha":
        match = any(re.fullmatch(r"deploer:[^/]+", tag) for tag in tags)
        if not match:
            image_errors.append("Не найден локальный образ с тегом deploer")
    elif compose and not missing:
        # Values are used only to render the existing Compose definitions.
        override = directory / ".env"
        if not override.exists():
            override.write_text(
                "VIRTUAL_HOST=pam.example.test\nPAM_MAIN_ADDRESS=192.0.2.10\n"
            )
        profiles = {}
        for profile in AIO_PROFILES:
            files = [f"compose/{kind}/{profile}.compose.yml" for kind in ("stacks", "overlays")]
            profiles[profile] = compare_images(directory, profile, files, tags)
            if profile == "workers" and worker_overlay:
                profiles["workers_with_overlay"] = compare_images(
                    directory, profile, [*files, str(worker_overlay)], tags
                )
        report["compose_profiles"] = profiles
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("aio", "ha"))
    parser.add_argument("archive", type=Path)
    parser.add_argument(
        "--compose",
        action="store_true",
        help="сверить теги локальных образов с реальным выводом Compose для AIO",
    )
    parser.add_argument(
        "--worker-overlay",
        type=Path,
        help="дополнительно проверить указанный Compose overlay для отдельных воркеров",
    )
    options = parser.parse_args()
    if options.compose and options.mode != "aio":
        parser.error("--compose поддерживается только для AIO")
    if options.worker_overlay and not options.compose:
        parser.error("--worker-overlay требует --compose")
    overlay = options.worker_overlay.resolve() if options.worker_overlay else None
    try:
        with tempfile.TemporaryDirectory(prefix="pam-audit-") as directory:
            report = audit(options.archive, options.mode, Path(directory), options.compose, overlay)
    except (OSError, EOFError, ValueError, tarfile.TarError) as error:
        print(f"Не удалось прочитать поставку: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2))
    profiles = report.get("compose_profiles", {})
    checked_profiles = [value for name, value in profiles.items() if not (overlay and name == "workers")]
    broken_profile = any(
        profile.get("error") or profile.get("missing_images")
        for profile in checked_profiles
    )
    return int(bool(report["missing_files"] or report["image_errors"] or broken_profile))


if __name__ == "__main__":
    sys.exit(main())
