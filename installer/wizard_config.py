"""Convert loopback wizard inputs to the regular installation config."""
from contextlib import contextmanager
import os
from pathlib import Path
import tempfile

from install_config import read_install_config, validate_install_config

FILE_FIELDS = {
    "postgresql": {"password_file", "ca_certificate", "client_certificate", "client_key"},
    "kafka": {"password_file", "ca_certificate", "client_certificate", "client_key"},
    "storage": {"secret_key_file", "ca_certificate"},
    "tls": {"certificate", "private_key"},
    "load_balancer": {"ca_certificate"},
}
MAX_FIELD_BYTES = 256 * 1024


@contextmanager
def configuration(payload, scratch):
    if not isinstance(payload, dict) or set(payload) - {"settings", "files", "config_path"}:
        raise ValueError("Некорректный запрос настройки установки")
    if "config_path" in payload:
        path = payload["config_path"]
        if set(payload) != {"config_path"} or not isinstance(path, str) or not path.strip():
            raise ValueError("Укажите файл настроек площадки")
        yield read_install_config(Path(path).expanduser())
        return
    settings = payload.get("settings", {})
    uploads = payload.get("files", {})
    if not isinstance(settings, dict) or not isinstance(uploads, dict):
        raise ValueError("Некорректный формат параметров или файлов")
    if set(settings) - FILE_FIELDS.keys() or set(uploads) - FILE_FIELDS.keys():
        raise ValueError("Неизвестный раздел параметров")

    with tempfile.TemporaryDirectory(prefix="site-config-", dir=scratch) as directory:
        root = Path(directory)
        spec = {}
        for section in settings.keys() | uploads.keys():
            fields = settings.get(section, {})
            files = uploads.get(section, {})
            allowed = FILE_FIELDS[section]
            if (
                not isinstance(fields, dict) or not isinstance(files, dict)
                or allowed.intersection(fields) or set(files) - allowed
            ):
                raise ValueError("Файлы нужно выбрать в соответствующих полях мастера")
            spec[section] = dict(fields)
            for name, value in files.items():
                if not isinstance(value, str) or not value:
                    raise ValueError(f"{section}.{name}: файл или значение пустое")
                content = value.encode("utf-8")
                if len(content) > MAX_FIELD_BYTES:
                    raise ValueError(f"{section}.{name}: файл превышает 256 КиБ")
                filename = f"{section}-{name}"
                descriptor = os.open(root / filename, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(descriptor, "wb") as target:
                    target.write(content)
                spec[section][name] = filename

        yield validate_install_config(spec, root)
