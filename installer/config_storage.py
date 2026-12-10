"""Save a reusable snapshot of the infrastructure settings after installation."""
from base64 import b64encode
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from install_config import require_text


VAULT_MOUNT = "pam-installer"
VAULT_KEY = "configuration"


@dataclass(frozen=True)
class ConfigurationStorage:
    directory: Path | None
    vault: bool


def storage_options(values):
    if not isinstance(values, dict) or set(values) - {"directory", "vault"}:
        raise ValueError("Некорректные параметры сохранения конфигурации")
    directory = None
    if "directory" in values:
        directory = Path(require_text(values, "directory", "сохранение").strip()).expanduser().resolve()
        if not directory.is_dir():
            raise ValueError("Выберите существующую папку для сохранения конфигурации")
    vault = values.get("vault", False)
    if type(vault) is not bool:
        raise ValueError("Для сохранения во встроенный Vault отметьте соответствующий параметр")
    return ConfigurationStorage(directory, vault)


def write_private(path, data):
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "wb") as file:
        file.write(data)


def json_bytes(data):
    return (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode()


def save_directory(parent, manifest, config, files):
    root = Path(tempfile.mkdtemp(prefix="pam-config-", dir=parent))
    try:
        if files:
            (root / "files").mkdir(mode=0o700)
        for name, content in files.items():
            write_private(root / name, content)
        write_private(root / "site.json", json_bytes(config))
        write_private(root / "installation.json", json_bytes(manifest))
    except OSError:
        shutil.rmtree(root, ignore_errors=True)
        raise
    return str(root / "site.json")


def vault_payload(manifest, config, files):
    data = {
        "installation": manifest,
        "configuration": config,
        "files_base64": {name: b64encode(content).decode("ascii") for name, content in files.items()},
    }
    return json_bytes({"options": {"cas": 0}, "data": data})


def save_configuration(storage, config, topology, release, write_vault):
    if storage is None or storage.directory is None and not storage.vault:
        return {}
    manifest = {"schema": 1, "release": release, "topology": topology}
    settings, files = {}, {}
    warnings = []
    try:
        for section, fields in config.items():
            settings[section] = dict(fields)
            for name, value in fields.items():
                if isinstance(value, Path):
                    relative = f"files/{section}-{name}"
                    files[relative] = value.read_bytes()
                    settings[section][name] = relative
    except OSError:
        return {"configuration_warnings": ["Не удалось прочитать один из файлов конфигурации для сохранения."]}
    result = {}
    if storage.directory is not None:
        try:
            result["configuration_file"] = save_directory(storage.directory, manifest, settings, files)
        except OSError:
            warnings.append("Не удалось сохранить конфигурацию на диск. Проверьте права и свободное место.")
    if storage.vault:
        try:
            write_vault(vault_payload(manifest, settings, files))
            result["vault_configuration"] = f"{VAULT_MOUNT}/{VAULT_KEY}"
        except (OSError, ValueError, subprocess.SubprocessError):
            warnings.append("Не удалось сохранить конфигурацию во встроенном Vault.")
    if warnings:
        result["configuration_warnings"] = warnings
    return result
