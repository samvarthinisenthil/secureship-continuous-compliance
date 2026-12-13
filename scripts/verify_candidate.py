"""Verify local SecureShip evidence without pushing an image or signing anything."""

import argparse
import hashlib
import json
import tarfile
from pathlib import Path

from scripts.evaluate import assess

FILES = ("image.json", "trivy.json", "controls.json", "sbom.cdx.json", "health.json")


def read_json(path):
    return json.loads(path.read_text())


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
        def read_entry(name):
            entry = saved.getmember(name)
            if not entry.isfile() or not 0 < entry.size <= 4 * 1024 * 1024:
                raise ValueError(f"Invalid archive entry: {name}")
            with saved.extractfile(entry) as stream:
                return stream.read()

        manifest = json.loads(read_entry("manifest.json"))
        if not isinstance(manifest, list) or len(manifest) != 1:
            raise ValueError("Expected one image in the Docker archive")
        config_id = "sha256:" + hashlib.sha256(read_entry(manifest[0]["Config"])).hexdigest()
    if config_id != image[0]["Id"]:
        raise ValueError("Archive config did not match the inspected image ID")

    with archive.open("rb") as stream:
        archive_hash = hashlib.file_digest(stream, "sha256").hexdigest()
    return {
        "pass": True,
        "image_id": config_id,
        "archive_sha256": archive_hash,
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
