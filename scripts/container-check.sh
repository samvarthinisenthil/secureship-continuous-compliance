#!/usr/bin/env bash
set -euo pipefail
image="${1:-secureship:ci}"
trivy="aquasec/trivy:0.72.0@sha256:cffe3f5161a47a6823fbd23d985795b3ed72a4c806da4c4df16266c02accdd6f"
mkdir -p evidence
rm -f evidence/{image.json,trivy.json,controls.json,sbom.cdx.json,health.json,candidate.json}
archive="$(mktemp -d)"
container=""
cleanup() {
  if [[ -n "$container" ]]; then docker rm -f "$container" >/dev/null 2>&1 || true; fi
  rm -rf "$archive"
}
trap cleanup EXIT

docker build --pull --tag "$image" .
docker image inspect "$image" > evidence/image.json
docker save "$image" -o "$archive/image.tar"
scan() {
  docker run --rm --mount "type=bind,src=$archive,dst=/input,readonly" "$trivy" image \
    --timeout 8m --quiet --cache-dir /tmp/trivy-cache --input /input/image.tar "$@"
}
scan --scanners vuln --format json > evidence/trivy.json
python3 scripts/evaluate.py --policy controls.json --image evidence/image.json \
  --scan evidence/trivy.json --output evidence/controls.json
scan --format cyclonedx > evidence/sbom.cdx.json

container=$(docker run --detach --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges --publish 127.0.0.1::8080 "$image")
address=$(docker port "$container" 8080/tcp)
for _ in {1..30}; do
  if curl --fail --silent --max-time 2 "http://$address/healthz" > evidence/health.json; then
    python3 -c 'import json; assert json.load(open("evidence/health.json")) == {"status": "ok"}'
    python3 -m scripts.verify_candidate --archive "$archive/image.tar"
    exit 0
  fi
  sleep 1
done
docker logs "$container" >&2
exit 1
