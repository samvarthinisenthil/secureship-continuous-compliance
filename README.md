# SecureShip | Continuous Compliance & Control Validation

SecureShip is a DevSecOps portfolio project that validates a minimal Flask service before release. It checks what Docker actually built, not just the contents of the Dockerfile, and keeps machine-readable evidence of the decision.

```text
Pull request / main / weekly run
  → tests → Docker build → Trivy scan → policy decision → health check
                                            │
                                 image + scan + decision evidence

Manual release from main
  → repeat checks on the release image → publish that image to GHCR
  → record its immutable digest → attest and verify (plan permitting)
```

## Controls

| Control | Requirement |
| --- | --- |
| CT-01 | The image runs as the dedicated non-root UID/GID 10001:10001. |
| CT-02 | The image only declares 8080/tcp. |
| CT-03 | The image has an enabled health probe. |
| CT-04 | The scan's image ID matches the inspected Docker image. |
| CT-05 | Reject HIGH and CRITICAL findings. In this lab, unfixed HIGH/CRITICAL findings are reported but only findings with a fix block the build; an empty or invalid scan fails closed. |
| Smoke test | Start the image with no added capabilities and a read-only filesystem, and verify the real HTTP health response. |

The vulnerability policy is deliberately not a certification. It does not prove the absence of exploitable issues. Review all findings, including unfixed ones. Scheduled runs use fresh scanner data to catch drift without a code change. The sandbox does not require an AWS account or deploy a public server.

## Run it

Python 3.12+, Docker, Bash and curl are needed for the full lab. Unit tests alone do not need Docker.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --require-hashes -r requirements.lock
python -m unittest discover -s tests -v
bash scripts/container-check.sh secureship:local
```

Look in `evidence/` for the Docker inspect record, raw Trivy scan, policy decisions, CycloneDX software bill of materials (SBOM), and HTTP smoke result. A blocked run uploads whatever evidence was generated before it stopped.

## 90-second interview demo

1. **0:00–0:20 · What is being enforced?** Point to CT-01 above: the built image must run as UID/GID `10001:10001`. The gate reads Docker's image configuration, not the Dockerfile text.
2. **0:20–0:50 · Show a clean build.** Open the [passing baseline run](https://github.com/samvarthinisenthil/secureship-continuous-compliance/actions/runs/48940046339). Show the Docker build, scan, SBOM, and HTTP health check. On newer runs, open `candidate.json` in the evidence artifact for the verified image ID and checksums.
3. **0:50–1:15 · Show a failed check.** Open the [closed demonstration PR](https://github.com/samvarthinisenthil/secureship-continuous-compliance/pull/1) and its [failed run](https://github.com/samvarthinisenthil/secureship-continuous-compliance/actions/runs/48940065343). Changing only the image user to `0:0` made CT-01 fail. The demo was not merged. This baseline demonstrates detection; a required check on `main` is what enforces the result.
4. **1:15–1:30 · Explain the boundary.** A passing scan is not a guarantee that an image is vulnerability-free. The local report is not signed provenance, and running CI does not publish anything to GHCR.

## Verify a release candidate without publishing

The normal container check now re-evaluates the scan, checks the recorded policy result, and verifies the health result and CycloneDX SBOM. It matches the config in the Docker save archive to the inspected image ID, then streams every filesystem layer in manifest order and compares its uncompressed SHA-256 to the config's `rootfs.diff_ids`. Raw tar and gzip-compressed layers are supported. A changed, missing, out-of-order or ambiguous referenced layer is rejected without extracting the image. The report `evidence/candidate.json` includes `verified_layer_diff_ids` (in order), plus SHA-256 checksums of the archive and each evidence file. This is an unsigned local consistency check, not a registry digest, a signature, or a verification of provenance.

To retain a fresh archive and recheck it against the evidence from the same build:

```bash
bash scripts/container-check.sh secureship:local
docker save secureship:local -o /tmp/secureship-candidate.tar
python3 -m scripts.verify_candidate --archive /tmp/secureship-candidate.tar
```

A separate, optional **Publish verified container** workflow can push from `main`, record the immutable GHCR digest, and attest and verify provenance on supported repositories. That workflow is not needed for the demo. The [GitHub branch protection guide](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/managing-a-branch-protection-rule) explains how to require the `SecureShip compliance gate` job on forks.

## Maintenance

Use Dependabot PRs to review updates to base images and Actions. Review Flask/Gunicorn upstream dependencies, then regenerate the hashed lock using `pip-compile --generate-hashes` from `requirements.in`. Revalidate all controls after an update. See [the runbook](docs/runbook.md) for triage and handoff.

This is the CI/CD adaptation of P7. It validates software delivery controls and does not claim to implement OpenSCAP/Wazuh host compliance or an AI remediation assistant.
