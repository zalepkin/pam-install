"""Discover local PAM installation kits without expanding native archives."""
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sys
import zipfile

from payload import MANIFEST_LIMIT, inspect_bundle, sha256

LABELS = {"aio": "AIO на Linux-ВМ по SSH", "local": "AIO на локальном Docker", "ha": "HA-кластер"}
NATIVE = re.compile(r"bz-pam-(\d+(?:\.\d+)+)\.(\d{10})-(aio|ha)\.tar\.gz")


def version_key(version):
    if re.fullmatch(r"\d+(?:\.\d+)*", version):
        parts = [int(x) for x in version.split(".")]
        while len(parts) > 1 and parts[-1] == 0:
            parts.pop()
        return (1, tuple(parts))
    return (0, version)


@dataclass(frozen=True)
class Kit:
    version: str
    mode: str
    archive: Path
    companion: Path = None
    checksum: str = ""
    companion_checksum: str = ""
    problem: str = ""

    @property
    def key(self):
        names = [self.version, self.mode, self.archive.name, self.companion.name if self.companion else ""]
        return hashlib.sha256(json.dumps(names).encode()).hexdigest()[:24]

    @property
    def files(self):
        return " + ".join(p.name for p in (self.archive, self.companion) if p)

    def verify(self):
        if self.problem:
            raise ValueError(self.problem)
        summary = None
        for path, digest, mode in ((self.archive, self.checksum, self.mode),
                                   (self.companion, self.companion_checksum, "aio")):
            if not path:
                continue
            if digest:
                with path.open("rb") as stream:
                    if sha256(stream) != digest:
                        raise ValueError(f"{path.name}: SHA-256 не совпадает с манифестом")
            data = inspect_bundle(path)
            if version_key(data["release"]) != version_key(self.version) or mode not in data["modes"]:
                raise ValueError(f"{path.name}: версия или топология внутри архива отличается от выбранной")
            if path == self.archive:
                summary = data
        return summary


def catalog_dir(path):
    return (path or Path(sys.argv[0]).resolve().parent).resolve(strict=True)


def discover(directory):
    kits, notes = [], []
    claimed = set()
    manifest = directory / "pam-catalog.json"
    if manifest.exists():
        if manifest.stat().st_size > MANIFEST_LIMIT:
            raise ValueError("Слишком большой pam-catalog.json")
        data = json.loads(manifest.read_text())
        if not isinstance(data, dict) or data.get("schema") != 1 or not isinstance(data.get("kits"), list):
            raise ValueError("Некорректный формат pam-catalog.json")
        for entry in data["kits"]:
            if not isinstance(entry, dict):
                raise ValueError("Некорректная запись комплекта")
            def artifact(field):
                name = entry.get(field)
                if not isinstance(name, str) or Path(name).name != name or name in ("", ".", ".."):
                    raise ValueError(f"В {field} требуется имя файла рядом с манифестом")
                path = directory / name
                if path.is_symlink():
                    raise ValueError(f"{name}: ожидается обычный файл")
                return path
            archive = artifact("archive")
            companion = artifact("companion") if "companion" in entry else None
            mode, version = entry.get("mode"), entry.get("version")
            if mode not in ("aio", "ha") or not isinstance(version, str) or not version.strip():
                raise ValueError("В комплекте укажите version и mode (aio или ha)")
            if companion and (mode != "ha" or companion == archive or not archive.name.endswith(".tar.gz")):
                raise ValueError("Парный архив AIO допустим для отдельного tar.gz HA")
            checks = [entry.get(k, "") for k in ("sha256", "companion_sha256")]
            if any(not isinstance(x, str) or x and not re.fullmatch(r"[a-f0-9]{64}", x) for x in checks):
                raise ValueError("Некорректный SHA-256 в pam-catalog.json")
            missing = [p.name for p in (archive, companion) if p and not p.is_file()]
            kits.append(Kit(version, mode, archive, companion, *checks,
                            problem="Добавьте " + ", ".join(missing) if missing else ""))
            claimed.add((archive, mode))

    files = sorted(p for p in directory.iterdir() if p.is_file() and not p.is_symlink())
    native = [(p, NATIVE.fullmatch(p.name)) for p in files]
    for path, match in native:
        if match:
            version, _, mode = match.groups()
            if (path, mode) in claimed:
                continue
            if mode == "ha" and version_key(version) == version_key("2.7.2"):
                pairs = [p for p, m in native if m and m[3] == "aio" and version_key(m[1]) == version_key(version)]
                if pairs:
                    kits.extend(Kit(version, mode, path, p) for p in pairs)
                else:
                    kits.append(Kit(version, mode, path, problem=f"Добавьте архив PAM {version} AIO"))
            else:
                kits.append(Kit(version, mode, path))
        elif path.suffix == ".zip":
            try:
                data = inspect_bundle(path)
                kits.extend(Kit(data["release"], mode, path) for mode in data["modes"] if (path, mode) not in claimed)
            except (ValueError, KeyError, TypeError, OSError, zipfile.BadZipFile):
                notes.append(f"{path.name}: не распознан ZIP поставки PAM")
        elif path.name.endswith(".tar.gz") and not any(p == path for p, _ in claimed):
            notes.append(f"{path.name}: для проверки укажите архив при запуске мастера")
    if len({k.key for k in kits}) != len(kits):
        raise ValueError("В каталоге повторяется один и тот же комплект")
    kits.sort(key=lambda k: version_key(k.version), reverse=True)
    return kits, notes


def variants(kit):
    return ("aio", "local") if kit.mode == "aio" else ("ha",)


def catalog_page(kits, notes):
    from html import escape
    sections = []
    versions = list(dict.fromkeys(k.version for k in kits))
    for version in versions:
        rows = []
        for kit in kits:
            if kit.version != version:
                continue
            actions = "".join(
                f'<a href="{kit.key}/{mode}/">{escape(LABELS[mode])}<span aria-hidden="true">→</span></a>'
                for mode in variants(kit)
            )
            if kit.problem:
                actions = f'<p class="problem" role="note">{escape(kit.problem)}</p>'
            files = "".join(f"<code>{escape(p.name)}</code>" for p in (kit.archive, kit.companion) if p)
            rows.append(f'<div class="kit"><h3>{kit.mode.upper()}</h3><div class="files">{files}</div>'
                        f'<div class="actions">{actions}</div></div>')
        sections.append(f'<section><h2><small>PAM</small> {escape(version)}</h2><div>{"".join(rows)}</div></section>')
    if not sections:
        sections.append("<p>Комплекты PAM не найдены. Проверьте каталог --dist-dir или укажите архив при запуске.</p>")
    notices = "".join(f"<p>{escape(note)}</p>" for note in notes)
    return ("""<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Установка PAM</title><style>
:root { color-scheme:dark; font:16px/1.5 system-ui,sans-serif; background:#101623; color:#e8edf7 }
* { box-sizing:border-box }
main { width:min(100%,920px); margin:0 auto; padding:clamp(24px,6vw,72px) 20px }
h1 { margin:0; font-size:clamp(30px,5vw,46px); line-height:1.15; letter-spacing:-.04em }
header p { color:#b5c3d4; margin:8px 0 28px }
section { display:grid; grid-template-columns:minmax(105px,1fr) minmax(0,4fr);
  border:1px solid #35465e; border-radius:14px; background:#192334; margin:16px 0; overflow:hidden }
h2 { margin:0; padding:20px; font-size:28px; line-height:1.2; background:#202f43; overflow-wrap:anywhere }
h2 small { display:block; font-size:14px; color:#b5c3d4; margin-bottom:5px }
.kit { padding:18px 22px }
.kit + .kit { border-top:1px solid #35465e }
h3 { margin:0 0 4px; font-size:18px }
.files { display:grid; gap:2px; color:#afbdd0; font-size:13px; overflow-wrap:anywhere }
.actions { display:flex; flex-wrap:wrap; gap:8px; margin-top:14px }
.actions a { display:inline-flex; align-items:center; gap:12px; padding:8px 13px; border-radius:7px;
  background:#293f55; border:1px solid #4a6781; color:#e6f4ff; text-decoration:none; font-weight:600 }
.actions a:hover,.actions a:focus-visible { background:#345670; outline:2px solid #9acdff }
.actions span { color:#9acdff }
.problem { margin:0; color:#ffdf9a }
@media(max-width:600px){ section { grid-template-columns:minmax(0,1fr) } h2 { font-size:22px; padding:12px 16px }
  h2 small { display:inline; margin-right:4px } .kit { padding:14px 16px } }
</style></head><body><main><header><h1>Установка PAM</h1><p>Выберите вариант установки для нужной версии.</p></header>""" +
            "".join(sections) + notices + "</main></body></html>").encode()
