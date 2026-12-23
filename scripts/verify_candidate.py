"""Verify local SecureShip evidence without pushing an image or signing anything."""

import argparse
import gzip
import hashlib
import json
import re
import tarfile
import zlib
from pathlib import Path

from scripts.evaluate import assess

FILES = ("image.json", "trivy.json", "controls.json", "sbom.cdx.json", "health.json")


def read_json(path):
    return json.loads(path.read_text())


def archive_entry(saved, members, name):
    if not isinstance(name, str) or len(members.get(name, [])) != 1:
        raise ValueError(f"Missing or ambiguous archive entry: {name}")
    entry = members[name][0]
    if not entry.isfile() or entry.size <= 0 or entry.issparse():
        raise ValueError(f"Invalid archive entry: {name}")
    return saved.extractfile(entry)


def read_metadata(saved, members, name):
    with archive_entry(saved, members, name) as stream:
        if stream.seek(0, 2) > 4 * 1024 * 1024:
            raise ValueError(f"Metadata entry too large: {name}")
        stream.seek(0)
        return stream.read()


def verify_layers(saved, members, manifest, config):
    """Compare each archive layer's uncompressed SHA-256 to its config DiffID."""
    rootfs = config.get("rootfs")
    diff_ids = rootfs.get("diff_ids") if isinstance(rootfs, dict) else None
    if (not isinstance(rootfs, dict) or rootfs.get("type") != "layers"
            or not isinstance(diff_ids, list) or not diff_ids
            or not all(isinstance(digest, str)
                       and re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
                       for digest in diff_ids)):
        raise ValueError("Missing or invalid image rootfs DiffIDs")
    layer_paths = manifest.get("Layers")
    if not isinstance(layer_paths, list) or len(layer_paths) != len(diff_ids):
        raise ValueError("Archive layer count does not match image rootfs")

    for index, (name, expected) in enumerate(zip(layer_paths, diff_ids)):
        with archive_entry(saved, members, name) as stream:
            # Docker archives can store raw tar layers or gzip-compressed blobs.
            compressed = stream.read(2) == b"\x1f\x8b"
            stream.seek(0)
            try:
                if compressed:
                    with gzip.GzipFile(fileobj=stream) as layer:
                        actual = hashlib.file_digest(layer, "sha256").hexdigest()
                else:
                    actual = hashlib.file_digest(stream, "sha256").hexdigest()
            except (OSError, EOFError, zlib.error) as error:
                raise ValueError(f"Invalid gzip data in archive layer {index + 1}") from error
        if "sha256:" + actual != expected:
            raise ValueError(f"Archive layer {index + 1} does not match image rootfs DiffID")
    return diff_ids


def verify(archive, evidence, policy):
    image = read_json(evidence / "image.json")
    assessment = assess(policy, image, read_json(evidence / "trivy.json"))
    if not assessment["pass"] or assessment != read_json(evidence / "controls.json"):
        raise ValueError("Policy did not pass or recorded controls did not match")
    if read_json(evidence / "health.json") != {"status": "ok"}:
        raise ValueError("Missing or unsuccessful health result")
    sbom = read_json(evidence / "sbom.cdx.json")
    if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("components"):
        raise ValueError("Missing or empty CycloneDX SBOM")

    # Read only named entries; never unpack the image archive to disk.
    with tarfile.open(archive, "r:") as saved:
        members = {}
        for member in saved.getmembers():
            members.setdefault(member.name, []).append(member)

        manifest = json.loads(read_metadata(saved, members, "manifest.json"))
        if not isinstance(manifest, list) or len(manifest) != 1:
            raise ValueError("Expected one image in the Docker archive")
        config_bytes = read_metadata(saved, members, manifest[0]["Config"])
        config_id = "sha256:" + hashlib.sha256(config_bytes).hexdigest()
        if config_id != image[0]["Id"]:
            raise ValueError("Archive config did not match the inspected image ID")
        diff_ids = verify_layers(saved, members, manifest[0], json.loads(config_bytes))

    with archive.open("rb") as stream:
        archive_hash = hashlib.file_digest(stream, "sha256").hexdigest()
    return {
        "pass": True,
        "image_id": config_id,
        "archive_sha256": archive_hash,
        "verified_layer_diff_ids": diff_ids,
        "evidence_sha256": {
            name: hashlib.sha256((evidence / name).read_bytes()).hexdigest() for name in FILES
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--evidence", default=Path("evidence"), type=Path)
    parser.add_argument("--policy", default=Path("controls.json"), type=Path)
    args = parser.parse_args()
    output = args.evidence / "candidate.json"
    try:
        output.unlink(missing_ok=True)
        report = verify(args.archive, args.evidence, read_json(args.policy))
        output.write_text(json.dumps(report, indent=2) + "\n")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, tarfile.TarError) as error:
        parser.exit(1, f"Candidate verification failed: {error}\n")
    print(f"Verified local image candidate: {report['image_id']}")


if __name__ == "__main__":
    main()
