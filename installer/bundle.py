#!/usr/bin/env python3
"""Build a PAM release bundle and materialize its AIO or HA deployment tree."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import tempfile
import zipfile
import zlib

from audit import image_metadata
from payload import (
    MANIFEST_LIMIT, MODES, SCHEMA, check_layout, materialize, safe_relative, sha256,
)
VERSION_MARKER = re.compile(r"@PAM_VERSION\(([a-zA-Z0-9_.-]+)\)@")


def local_input(root, value):
    relative = safe_relative(value)
    path = root
    for part in relative.parts:
        path = path / part
        if path.is_symlink():
            raise ValueError(f"Входной путь содержит символическую ссылку: {value}")
    return path


def file_record(source, blobs, expected=None):
    status = source.stat()
    if not stat.S_ISREG(status.st_mode):
        raise ValueError(f"Требуется обычный файл: {source}")
    with source.open("rb") as stream:
        checksum = sha256(stream)
        size = stream.tell()
    if expected is not None and checksum != expected:
        raise ValueError(f"SHA-256 не совпадает: {source}")
    blobs.setdefault(checksum, source)
    return {
        "sha256": checksum,
        "size": size,
        "mode": 0o755 if status.st_mode & stat.S_IXUSR else 0o644,
    }


def substitute(value, components):
    rendered = VERSION_MARKER.sub(lambda match: components[match[1]], value)
    if "@PAM_VERSION(" in rendered:
        raise ValueError("Некорректный маркер версии в спецификации или конфигурации")
    return rendered


def deployment_tree(root, output, blobs, templates, components, generated):
    if not root.is_dir():
        raise ValueError(f"Отсутствует дерево деплоя: {root}")
    if output.is_relative_to(root):
        raise ValueError("Поместите выходной бандл вне дерева деплоя")
    files = {}
    directories = set()
    for source in sorted(root.rglob("*")):
        name = source.relative_to(root).as_posix()
        safe_relative(name)
        if source.is_symlink():
            raise ValueError(f"Символическая ссылка в дереве деплоя: {name}")
        if source.is_dir():
            directories.add(name)
        else:
            content = source
            if name in templates:
                if source.stat().st_size > MANIFEST_LIMIT:
                    raise ValueError(f"Слишком большой шаблон: {name}")
                content = generated / name
                content.parent.mkdir(parents=True, exist_ok=True)
                content.write_bytes(substitute(source.read_bytes().decode(), components).encode())
                content.chmod(source.stat().st_mode & 0o777)
            files[name] = file_record(content, blobs)
    missing_templates = sorted(templates - set(files))
    if missing_templates:
        raise ValueError(f"Не найдены шаблоны деплоя: {', '.join(missing_templates)}")
    return files, directories


def image_tags(source):
    with source.open("rb") as stream:
        images = image_metadata(stream)
    return {
        (tag, image["platform"])
        for image in images
        for tag in image["tags"]
    }


def read_release(spec, output, stage):
    root = spec.parent
    data = json.loads(spec.read_text())
    if data["schema"] != SCHEMA or set(data["modes"]) != set(MODES):
        raise ValueError("Нужна спецификация schema=1 с разделами aio и ha")
    release = data["release"]
    components = data["components"]
    if not isinstance(release, str) or not release.strip():
        raise ValueError("Укажите версию выпуска")
    if not isinstance(components, dict) or not components or any(
        not isinstance(version, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._+-]{0,127}", version)
        for version in components.values()
    ):
        raise ValueError("Для каждого компонента нужна версия")
    manifest = {"schema": SCHEMA, "release": release, "components": components, "modes": {}}
    blobs = {}
    checks = {}
    artifact_records = {}
    used_components = set()
    for mode in MODES:
        config = data["modes"][mode]
        tree = local_input(root, config["deployment"])
        templates = {safe_relative(name).as_posix() for name in config.get("templates", [])}
        files, directories = deployment_tree(tree, output, blobs, templates, components, stage / mode)
        for artifact in config["artifacts"]:
            name = substitute(artifact["path"], components)
            safe_relative(name)
            if name in files or name in directories:
                raise ValueError(f"{mode}: повторяющийся путь артефакта {name}")
            component = artifact["component"]
            if component not in components:
                raise ValueError(f"{mode}: отсутствует версия компонента {component}")
            source = local_input(root, substitute(artifact["source"], components))
            if source not in artifact_records:
                artifact_records[source] = file_record(source, blobs)
            record = artifact_records[source].copy()
            if "sha256" in artifact and artifact["sha256"] != record["sha256"]:
                raise ValueError(f"SHA-256 не совпадает: {source}")
            record["component"] = component
            used_components.add(component)
            if "image" in artifact:
                expected = substitute(artifact["image"], components)
                platform = artifact.get("platform", "linux/amd64")
                if source not in checks:
                    checks[source] = image_tags(source)
                if (expected, platform) not in checks[source]:
                    raise ValueError(f"{mode}: в {source.name} нет образа {expected} для {platform}")
                record.update(image=expected, platform=platform)
            files[name] = record
        check_layout(files, directories, config["entrypoint"])
        manifest["modes"][mode] = {
            "entrypoint": config["entrypoint"], "files": files, "directories": sorted(directories)
        }
    unused = sorted(set(components) - used_components)
    if unused:
        raise ValueError(f"Для компонентов нет файлов: {', '.join(unused)}")
    return manifest, blobs


def pack(spec, output):
    if output.exists():
        raise ValueError(f"Выходной файл уже существует: {output}")
    with tempfile.TemporaryDirectory(prefix=".pam-pack-", dir=output.parent) as stage:
        stage = Path(stage)
        manifest, blobs = read_release(spec, output, stage)
        data = json.dumps(manifest, sort_keys=True, ensure_ascii=False, indent=2).encode() + b"\n"
        if len(data) > MANIFEST_LIMIT:
            raise ValueError("Манифест выпуска превышает 4 МиБ")
        archive_path = stage / "bundle.zip"
        archive_path.touch(mode=0o600)
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr(zipfile.ZipInfo("release.json"), data)
            for checksum, source in sorted(blobs.items()):
                entry = zipfile.ZipInfo(f"blobs/{checksum}")
                entry.compress_type = zipfile.ZIP_DEFLATED
                # ZipInfo's streaming compression level on Python 3.10–3.12.
                entry._compresslevel = 1
                with source.open("rb") as stream, archive.open(entry, "w", force_zip64=True) as blob:
                    if sha256(stream, blob) != checksum:
                        raise ValueError(f"Файл изменился в процессе сборки: {source}")
        os.link(archive_path, output)
    return {
        "release": manifest["release"],
        "bundle": str(output),
        "files": {mode: len(manifest["modes"][mode]["files"]) for mode in MODES},
        "unique_blobs": len(blobs),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    pack_parser = commands.add_parser("pack", help="собрать общий дистрибутив по спецификации")
    pack_parser.add_argument("spec", type=Path)
    pack_parser.add_argument("output", type=Path)
    unpack_parser = commands.add_parser("materialize", help="восстановить дерево деплоя для одного режима")
    unpack_parser.add_argument("bundle", type=Path)
    unpack_parser.add_argument("mode", choices=MODES)
    unpack_parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        output = args.output.parent.resolve(strict=True) / args.output.name
        if args.command == "pack":
            result = pack(args.spec.resolve(strict=True), output)
        else:
            result = materialize(args.bundle, args.mode, output)
    except (
        OSError, EOFError, ValueError, TypeError, KeyError, tarfile.TarError,
        zipfile.BadZipFile, zlib.error,
    ) as error:
        print(f"Ошибка комплектации: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
