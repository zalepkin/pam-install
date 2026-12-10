"""Compare Docker save archive identities with the image store on the target."""
import hashlib
import json
import shlex
import tarfile


def image_identities(path):
    def metadata(name):
        member = archive.getmember(name)
        if not member.isfile() or member.size > 4 * 1024 * 1024:
            raise ValueError("Unsupported image metadata")
        return archive.extractfile(member).read()

    try:
        with tarfile.open(path) as archive:
            entries = json.loads(metadata("manifest.json"))
            if len(entries) != 1:
                return []
            entry = entries[0]
            config = metadata(entry["Config"])
            platform = json.loads(config)
            if (platform["os"], platform["architecture"]) != ("linux", "amd64"):
                return []
            config_id = "sha256:" + hashlib.sha256(config).hexdigest()
            tags = entry["RepoTags"]
            if not tags or not all(isinstance(t, str) and t and not t.startswith("-") for t in tags):
                return []
            identities = {tag: [config_id] for tag in tags}
            # Classic Docker reports the config ID. Containerd can report the OCI manifest ID.
            if "index.json" in archive.getnames():
                for desc in json.loads(metadata("index.json"))["manifests"]:
                    digest = desc["digest"]
                    tag = desc.get("annotations", {}).get("io.containerd.image.name")
                    if tag not in identities or not digest.startswith("sha256:"):
                        continue
                    data = metadata("blobs/sha256/" + digest[7:])
                    if ("sha256:" + hashlib.sha256(data).hexdigest() == digest
                            and json.loads(data).get("config", {}).get("digest") == config_id):
                        identities[tag].append(digest)
            return list(identities.items())
    except (ValueError, KeyError, TypeError, IndexError, tarfile.TarError, EOFError):
        return []  # Let Docker handle other save formats.


def load_command(path):
    lines = []
    for tag, digests in image_identities(path):
        actual = "docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Id}}' " + shlex.quote(tag)
        patterns = "|".join(shlex.quote("linux/amd64 " + digest) for digest in digests)
        lines.append(f'case "$({actual} 2>/dev/null)" in {patterns}) ;; *) same=false ;; esac')
    load = 'docker load --input "$1"'
    if not lines:
        return load
    return "\n".join(["same=true", *lines, 'if "$same"; then echo "Cached: $1"; else ' + load + "; fi"])


def prepare_remote_loader(tree):
    cases = ['set -eu', 'case "$1" in']
    for path in sorted((tree / "images").glob("*.tar.gz")):
        cases.extend([shlex.quote(str(path.relative_to(tree))) + ")", load_command(path), ";;"])
    cases.extend(['*) docker load --input "$1" ;;', 'esac'])
    (tree / "pam-load-image.sh").write_text("\n".join(cases) + "\n")
