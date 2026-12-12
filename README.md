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

## Show the controls in an interview

1. Start on a new branch and change `USER 10001:10001` in the Dockerfile to `USER 0:0`. Open a PR and **do not merge it**. CT-01 should fail. No external service or exploit is needed.
2. Restore the non-root setting. Open Actions and compare the two runs and their evidence. Unit tests also cover a mismatched scan, an empty scan, and synthetic vulnerability findings.
3. Configure the `SecureShip compliance gate` job as a [required status check](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/managing-a-branch-protection-rule) for `main` if your repository plan supports it. Without this rule, the status can fail but GitHub will not automatically prevent a merge.
4. Run **Publish verified container** from `main` once the checks pass. The workflow pushes to GitHub Container Registry using the built-in token and writes the immutable digest to the run artifacts. It does not deploy the image.
5. [GitHub attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) run automatically in a public repo. For a supported private repo, set the Actions variable `ENABLE_PRIVATE_ATTESTATIONS=true`; otherwise the private release still records the digest and evidence but does not claim signed provenance.

## Maintenance

Use Dependabot PRs to review updates to base images and Actions. Review Flask/Gunicorn upstream dependencies, then regenerate the hashed lock using `pip-compile --generate-hashes` from `requirements.in`. Revalidate all controls after an update. See [the runbook](docs/runbook.md) for triage and handoff.

This is the CI/CD adaptation of P7. It validates software delivery controls and does not claim to implement OpenSCAP/Wazuh host compliance or an AI remediation assistant.
