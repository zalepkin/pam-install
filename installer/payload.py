"""Read the offline PAM release format without access to build infrastructure."""
import gzip
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import tarfile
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


def native_archive(bundle):
    with bundle.open("rb") as source:
        return source.read(2) == b"\x1f\x8b"


def read_native_release(bundle, tree=None):
    files = set()
    directories = set()
    size = 0
    release = None
    ha_release = None
    try:
        with gzip.open(bundle, "rb") as stream, tarfile.open(fileobj=stream, mode="r|") as archive:
            for member in archive:
                if member.name in (".", "./") and member.isdir():
                    continue
                name = str(safe_relative(member.name.removeprefix("./")))
                if name in files or name in directories:
                    raise ValueError(f"Повторяющийся путь в поставке: {name}")
                if member.isdir():
                    directories.add(name)
                    if tree is not None:
                        (tree / name).mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile() or member.issparse():
                    raise ValueError(f"Неподдерживаемый тип файла: {name}")
                files.add(name)
                size += member.size
                source = archive.extractfile(member)
                if name in ("envs/.env", "pam-deploy.sh"):
                    if member.size > MANIFEST_LIMIT:
                        raise ValueError(f"Слишком большой {name}")
                    data = source.read()
                    if name == "pam-deploy.sh":
                        tag = re.search(rb"^DEPLOER_VERSION=deploer:([0-9.]+)$", data, re.M)
                        ha_release = tag[1].decode() if tag else None
                if name == "envs/.env":
                    match = re.search(rb"^RELEASE_VERSION=([a-zA-Z0-9._+-]+)\s*$", data, re.M)
                    release = match[1].decode() if match else None
                if tree is not None:
                    target = tree / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with target.open("xb") as output:
                        if name in ("envs/.env", "pam-deploy.sh"):
                            output.write(data)
                        else:
                            shutil.copyfileobj(source, output, BLOCK)
                    target.chmod(member.mode & 0o777)
            while stream.read(BLOCK):
                pass
    except tarfile.TarError as error:
        raise ValueError(f"Повреждён архив PAM: {error}") from error
    if ha_release and {"plays/pam.yml", "hosts/example/inventory/inventory.yml"} <= files:
        check_layout(files, directories, "pam-deploy.sh")
        return {"release": ha_release, "components": {}, "modes": {
            "ha": {"entrypoint": "pam-deploy.sh", "files": len(files), "bytes": size}}}
    required = {"Makefile", "compose/stacks/all.compose.yml", "compose/overlays/all.compose.yml"}
    if not release or required - files or not any(name.startswith("images/") for name in files):
        raise ValueError("Архив не содержит полного дерева установки PAM AIO или HA")
    check_layout(files, directories, "Makefile")
    return {"release": release, "components": {}, "modes": {
        "aio": {"entrypoint": "Makefile", "files": len(files), "bytes": size}
    }}


def inspect_bundle(bundle, verify=False):
    if native_archive(bundle):
        return read_native_release(bundle)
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
    if native_archive(bundle):
        with tempfile.TemporaryDirectory(prefix=".pam-unpack-", dir=output.parent) as stage:
            tree = Path(stage) / "deployment"
            tree.mkdir(mode=0o700)
            summary = read_native_release(bundle, tree)
            if mode not in summary["modes"]:
                raise ValueError(f"В архиве отсутствует режим {mode.upper()}")
            if output.exists() or output.is_symlink():
                raise ValueError(f"Каталог назначения уже существует: {output}")
            tree.rename(output)
        return {"release": summary["release"], "mode": mode, "entrypoint": summary["modes"][mode]["entrypoint"]}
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


