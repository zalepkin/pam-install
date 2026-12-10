"""Read the offline PAM release format without access to build infrastructure."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import tempfile
import zipfile

MODES = ("aio", "ha")
SCHEMA = 1
BLOCK = 1024 * 1024
MANIFEST_LIMIT = 4 * BLOCK


def safe_relative(value):
    path = PurePosixPath(value)
    if (
        not path.parts or path.is_absolute() or ".." in path.parts
        or path.as_posix() != value or "\\" in value
        or any(ord(char) < 32 for char in value)
    ):
        raise ValueError(f"Недопустимый относительный путь: {value!r}")
    return path


def sha256(source, target=None):
    digest = hashlib.sha256()
    for block in iter(lambda: source.read(BLOCK), b""):
        digest.update(block)
        if target is not None:
            target.write(block)
    return digest.hexdigest()


def check_layout(files, directories, entrypoint):
    safe_relative(entrypoint)
    if entrypoint not in files:
        raise ValueError(f"Точка входа отсутствует в дереве деплоя: {entrypoint}")
    for name in set(files) | directories:
        path = safe_relative(name)
        if name in files and name in directories:
            raise ValueError(f"Файл совпадает с директорией: {name}")
        if any(parent.as_posix() in files for parent in path.parents):
            raise ValueError(f"Родительский путь является файлом: {name}")


def load_manifest(archive):
    names = archive.namelist()
    if len(names) != len(set(names)):
        raise ValueError("Бандл содержит повторяющиеся записи")
    if archive.getinfo("release.json").file_size > MANIFEST_LIMIT:
        raise ValueError("Манифест выпуска превышает 4 МиБ")
    manifest = json.loads(archive.read("release.json"))
    if manifest["schema"] != SCHEMA or set(manifest["modes"]) != set(MODES):
        raise ValueError("Неизвестный формат бандла или отсутствует режим установки")
    expected_names = {"release.json"}
    for mode in MODES:
        layout = manifest["modes"][mode]
        check_layout(layout["files"], set(layout["directories"]), layout["entrypoint"])
        for name, info in layout["files"].items():
            path = blob_path(name, info)
            if archive.getinfo(path).file_size != info["size"]:
                raise ValueError(f"{mode}: размер файла не совпадает: {name}")
            expected_names.add(path)
    if set(names) != expected_names:
        raise ValueError("Бандл содержит файлы, которых нет в манифесте")
    return manifest


def blob_path(name, info):
    checksum = info["sha256"]
    if (
        not re.fullmatch(r"[a-f0-9]{64}", checksum)
        or info["mode"] not in (0o644, 0o755)
        or type(info["size"]) is not int
        or info["size"] < 0
    ):
        raise ValueError(f"Повреждён манифест файла: {name}")
    return f"blobs/{checksum}"


def verify_blob(archive, name, info, target=None):
    with archive.open(blob_path(name, info)) as source:
        if sha256(source, target) != info["sha256"]:
            raise ValueError(f"SHA-256 не совпадает: {name}")


def describe(manifest):
    return {
        "release": manifest["release"],
        "components": manifest["components"],
        "modes": {
            mode: {
                "entrypoint": layout["entrypoint"],
                "files": len(layout["files"]),
                "bytes": sum(info["size"] for info in layout["files"].values()),
            }
            for mode, layout in manifest["modes"].items()
        },
    }


def inspect_bundle(bundle, verify=False):
    with zipfile.ZipFile(bundle) as archive:
        manifest = load_manifest(archive)
        verified = set()
        if verify:
            for layout in manifest["modes"].values():
                for name, info in layout["files"].items():
                    checksum = info["sha256"]
                    if checksum not in verified:
                        verify_blob(archive, name, info)
                        verified.add(checksum)
    summary = describe(manifest)
    if verify:
        summary["verified_blobs"] = len(verified)
    return summary


def materialize(bundle, mode, output):
    if output.exists() or output.is_symlink():
        raise ValueError(f"Каталог назначения уже существует: {output}")
    with zipfile.ZipFile(bundle) as archive:
        manifest = load_manifest(archive)
        layout = manifest["modes"][mode]
        files = layout["files"]
        needed = sum(info["size"] for info in files.values())
        if shutil.disk_usage(output.parent).free < needed:
            raise ValueError(f"Для подготовки {mode.upper()} требуется {needed} свободных байт")
        with tempfile.TemporaryDirectory(prefix=".pam-unpack-", dir=output.parent) as stage:
            tree = Path(stage) / "deployment"
            tree.mkdir(mode=0o700)
            for name in layout["directories"]:
                (tree / name).mkdir(parents=True, exist_ok=True)
            for name, info in sorted(files.items()):
                target = tree / name
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as file:
                    verify_blob(archive, name, info, file)
                target.chmod(info["mode"])
            if output.exists() or output.is_symlink():
                raise ValueError(f"Каталог назначения уже существует: {output}")
            tree.rename(output)
    return {"release": manifest["release"], "mode": mode, "entrypoint": layout["entrypoint"]}


