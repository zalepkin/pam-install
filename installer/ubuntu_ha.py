"""Enable Ubuntu 26.04 in the extracted PAM 2.7.2 HA deployment."""
import re

UBUNTU = "(ansible_facts['distribution'] == 'Ubuntu' and ansible_facts['distribution_version'] == '26.04')"
ASTRA = "ansible_facts['os_family'] == \"Astra Linux\""
MAJOR = "ansible_facts['distribution_major_version'] | int >= 1"
RELEASE = "ansible_facts['distribution_release'] == '1.8_x86-64'"


def configure_ubuntu(tree):
    plays = tree / "plays"
    postgres = plays / "roles/bizone.pam.pg-single"
    condition = f"({ASTRA} and {MAJOR} and {RELEASE}) or {UBUNTU}"
    for name in ("docker", "events", "pam", "worker-ssh", "worker-rdp-ctl", "nfs-server"):
        path = plays / f"{name}.yml"
        path.write_text(path.read_text().replace(f"{ASTRA} and {MAJOR} and {RELEASE}", condition))

    # These tasks use pg_createcluster and pg_ctlcluster on both distributions.
    sequence = re.escape(ASTRA) + r"\n( +)- " + re.escape(MAJOR) + r"\n\1- " + re.escape(RELEASE)
    for name in ("tasks/main.yml", "tasks/01-prepare.yml", "handlers/main.yml"):
        path = postgres / name
        path.write_text(re.sub(sequence, condition, path.read_text()))

    variables = postgres / "vars/Astra_linux_SE_1.8.yml"
    ubuntu = variables.read_text().replace("postgresql_pckg_version: 15", "postgresql_pckg_version: 18")
    (postgres / "vars/Ubuntu_26.04.yml").write_text(ubuntu.replace("  - postgresql-contrib\n", ""))
    with (postgres / "tasks/00-variables.yml").open("a") as out:
        out.write(f'\n- name: Load Ubuntu PostgreSQL package settings\n'
                  f'  ansible.builtin.include_vars: Ubuntu_26.04.yml\n  when: {UBUNTU}\n')
    path = tree / "hosts/example/inventory/host_vars/pam-postgresql-01"
    path.write_text(path.read_text().replace("{% if " + ASTRA + " %}",
                                             "{% if " + ASTRA + " or " + UBUNTU + " %}"))
