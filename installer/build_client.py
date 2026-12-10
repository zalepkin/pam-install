#!/usr/bin/env python3
"""Собирает автономную клиентскую утилиту PAM в Python zipapp."""
import argparse
import os
from pathlib import Path
import shutil
import tempfile
import zipapp


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    source = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix=".pam-client-", dir=args.output.parent) as scratch:
        scratch = Path(scratch)
        app = scratch / "app"
        app.mkdir()
        shutil.copyfile(source / "client.py", app / "__main__.py")
        for module in (
            "aio.py", "catalog.py", "audit.py", "config_storage.py", "demo_aio.py", "external_aio.py", "external_ha.py", "external_services.py",
            "InitTopics.java", "image_cache.py", "ha.py", "ha_site.py", "ubuntu_ha.py", "install_config.py", "local_aio.py", "maintenance.py", "payload.py", "preflight.py",
            "stage.py", "terminal_wizard.py", "wizard_config.py",
        ):
            shutil.copyfile(source / module, app / module)
        (app / "demo").mkdir()
        shutil.copyfile(source / "demo/index.html", app / "demo/index.html")
        output = scratch / "pam-installer.pyz"
        zipapp.create_archive(app, output, interpreter="/usr/bin/env python3", compressed=True)
        output.chmod(0o755)
        os.link(output, args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
