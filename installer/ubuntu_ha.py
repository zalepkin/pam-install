"""Adapt the stock HA deployment to Ubuntu LTS hosts."""
import json
import re

UBUNTU_POSTGRES = {"22.04": 14, "24.04": 16, "26.04": 18}
UBUNTU = (
    "(ansible_facts['distribution'] == 'Ubuntu' and "
    f"ansible_facts['distribution_version'] in {list(UBUNTU_POSTGRES)!r})"
)
ASTRA = "ansible_facts['os_family'] == \"Astra Linux\""
MAJOR = "ansible_facts['distribution_major_version'] | int >= 1"
RELEASE = "ansible_facts['distribution_release'] == '1.8_x86-64'"


def configure_ubuntu(tree):
    plays = tree / "plays"
    postgres = plays / "roles/bizone.pam.pg-single"
    condition = f"({ASTRA} and {MAJOR} and {RELEASE}) or {UBUNTU}"
    for name in ("docker", "events", "pam", "worker-ssh", "worker-rdp-ctl", "nfs-server"):
        path = plays / f"{name}.yml"
        if path.is_file():
            path.write_text(path.read_text().replace(f"{ASTRA} and {MAJOR} and {RELEASE}", condition))

    variables = postgres / "vars/Astra_linux_SE_1.8.yml"
    if not variables.is_file():
        return

    # These tasks use pg_createcluster and pg_ctlcluster on both distributions.
    sequence = re.escape(ASTRA) + r"\n( +)- " + re.escape(MAJOR) + r"\n\1- " + re.escape(RELEASE)
    for name in ("tasks/main.yml", "tasks/01-prepare.yml", "handlers/main.yml"):
        path = postgres / name
        path.write_text(re.sub(sequence, condition, path.read_text()))

    def postgres_version(match):
        stock = match[1]
        # The example's host_vars take precedence over the role variables.
        selected = f"{UBUNTU_POSTGRES!r}.get(ansible_facts['distribution_version'], {stock})"
        expression = "{{ " + selected + f" if {UBUNTU} else {stock}" + " }}"
        return "postgresql_pckg_version: " + json.dumps(expression)

    version_setting = r"^postgresql_pckg_version: (\d+)$"
    ubuntu = re.sub(version_setting, postgres_version, variables.read_text(), flags=re.M)
    (postgres / "vars/Ubuntu.yml").write_text(ubuntu.replace("  - postgresql-contrib\n", ""))
    with (postgres / "tasks/00-variables.yml").open("a") as out:
        out.write(f'\n- name: Load Ubuntu PostgreSQL package settings\n'
                  f'  ansible.builtin.include_vars: Ubuntu.yml\n  when: {UBUNTU}\n')
    path = tree / "hosts/example/inventory/host_vars/pam-postgresql-01"
    settings = re.sub(version_setting, postgres_version, path.read_text(), flags=re.M)
    path.write_text(settings.replace("{% if " + ASTRA + " %}", "{% if " + ASTRA + " or " + UBUNTU + " %}"))
