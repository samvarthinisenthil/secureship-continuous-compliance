"""Evaluate observed image metadata and a Trivy scan, never the Dockerfile text."""

import argparse
import json
import re
from pathlib import Path


def assess(policy, image, scan):
    findings = []

    def control(identifier, passes, detail):
        findings.append({"control": identifier, "pass": passes, "detail": detail})

    if not isinstance(image, list) or len(image) != 1 or not isinstance(image[0], dict):
        raise ValueError("Expected exactly one Docker image inspect result")
    config = image[0].get("Config")
    if not isinstance(config, dict):
        raise ValueError("Missing Docker Config")
    expected = f'{policy["required_uid"]}:{policy["required_gid"]}'
    control("CT-01/non-root", expected == config.get("User"), f"Expected {expected}; observed {config.get('User')!r}")

    ports = config.get("ExposedPorts") or {}
    expected_port = policy["required_port"]
    control("CT-02/ports", set(ports) == {expected_port}, f"Expected only {expected_port}; observed {sorted(ports)}")

    health = (config.get("Healthcheck") or {}).get("Test", [])
    if policy["required_healthcheck"]:
        control("CT-03/healthcheck", len(health) > 1 and health[0] in {"CMD", "CMD-SHELL"}, "Image must have an enabled health check")

    expected_id = image[0].get("Id")
    metadata = scan.get("Metadata")
    scan_id = metadata.get("ImageID") if isinstance(metadata, dict) else None
    if not isinstance(expected_id, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", expected_id):
        raise ValueError("Missing or invalid Docker image ID")
    control("CT-04/scan-image-match", expected_id == scan_id, "The scan must cover the inspected image ID")

    results = scan.get("Results")
    if scan.get("SchemaVersion") != 2 or scan.get("ArtifactType") != "container_image" or not isinstance(results, list) or not results:
        raise ValueError("Expected a nonempty Trivy v2 container scan")
    if not all(isinstance(result, dict) for result in results) or not any(result.get("Class") in {"os-pkgs", "lang-pkgs"} for result in results):
        raise ValueError("No package scan results")
    blocked = []
    for result in results:
        vulnerabilities = result.get("Vulnerabilities")
        if vulnerabilities is None:
            vulnerabilities = []
        if not isinstance(vulnerabilities, list):
            raise ValueError("Malformed vulnerability list")
        for v in vulnerabilities:
            if not isinstance(v, dict) or not all(isinstance(v.get(k), str) and v[k] for k in ("VulnerabilityID", "Severity", "PkgName")):
                raise ValueError("Malformed vulnerability entry")
            fixed = v.get("FixedVersion", "")
            if not isinstance(fixed, str):
                raise ValueError("Malformed fixed version")
            if v["Severity"].upper() in policy["blocked_severities"] and (fixed.strip() or not policy["require_fix_for_block"]):
                blocked.append({k: v[k] for k in ("VulnerabilityID", "Severity", "PkgName")} | {"FixedVersion": fixed})
    control("CT-05/vulnerabilities", not blocked, blocked)
    return {"pass": all(c["pass"] for c in findings), "controls": findings}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("policy", "image", "scan", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        result = assess(*(json.loads(p.read_text()) for p in (args.policy, args.image, args.scan)))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        result = {"pass": False, "error": str(error)}
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
