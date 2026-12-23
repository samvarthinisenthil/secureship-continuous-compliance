# Operator runbook

## Triage a failed check

- **CT-01 to CT-03:** Start with evidence/image.json. Restore the intended non-root identity, port and probe. Rebuild. Do not weaken the policy to make the failure disappear.
- **CT-04 or malformed evidence:** Check the scanner and Docker image IDs. Discard stale output, rebuild, and rerun. A failed database download is not a clean scan.
- **Candidate archive verification:** If an archive layer's DiffID or layer count does not match the image config, discard the inconsistent archive and regenerate it with `docker save` from the inspected image. Keep the archive and evidence from the same run. `candidate.json` reports the verified layer DiffIDs on success; a failed verification must not leave a stale passing report. Raw tar and gzip layers are supported; other compressed formats are not supported by this check.
- **CT-05:** Read the full vulnerability record and note package, severity, installed version and fixed version. Update the base or dependency, then rerun. Unfixed findings are visible in the raw scan and should be tracked.
- **Smoke test:** Read container logs and confirm the server can run with a read-only filesystem, a writable temporary directory, and the expected port.
- **Publish or attestation failure:** Check package access, the digest and the repository plan. Do not claim provenance before the verification step passes. Do not use or share a broad personal token to work around package permissions.

## Handoff

Keep a passing and failing CI run (or the downloaded evidence), one diagram from the README, and the exact image digest if you publish. Record the date and the policy revision alongside the results. For stronger protection, require PRs and the status check, and require independent review of changes to policies or workflow files. A repository owner can still change repository settings; this sample is not production governance.

## Interview summary

Explain one change you intentionally blocked, the evidence that explained why, and how you verified the fix. Add a release or provenance claim to your résumé only after watching that step pass on GitHub.
