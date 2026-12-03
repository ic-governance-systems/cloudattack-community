#!/usr/bin/env bash
set -euo pipefail

image="${1:?usage: qualify-container.sh <image-ref> <expected-version> <expected-revision> <identity-file>}"
expected_version="${2:?usage: qualify-container.sh <image-ref> <expected-version> <expected-revision> <identity-file>}"
expected_revision="${3:?usage: qualify-container.sh <image-ref> <expected-version> <expected-revision> <identity-file>}"
snapshot_file="${4:?usage: qualify-container.sh <image-ref> <expected-version> <expected-revision> <before-snapshot> <buildx-metadata>}"
build_metadata="${5:?usage: qualify-container.sh <image-ref> <expected-version> <expected-revision> <before-snapshot> <buildx-metadata>}"
fixture_dir="$(pwd)/internal/input/testdata"
work="$(mktemp -d "${TMPDIR:-/tmp}/cloudattack-container.XXXXXX")"
runtime_evidence="$(pwd)/${RUNTIME_EVIDENCE:-container-runtime-identities.json}"
printf '[]\n' > "$runtime_evidence"
created_ids="$work/container-ids.txt"
: > "$created_ids"
cleanup() {
  while IFS= read -r container_id; do
    [[ -n "$container_id" ]] && docker rm -f "$container_id" >/dev/null 2>&1 || true
  done < "$created_ids"
  rm -rf -- "$work"
}
trap cleanup EXIT
docker_args=(--network none --read-only --cap-drop=ALL --security-opt no-new-privileges:true --memory 512m --cpus 1 --pids-limit 64 --mount "type=bind,src=$fixture_dir,dst=/fixtures,readonly")

capture_runtime_identity() {
  label="$1"
  status="$2"
  cidfile="$3"
  container_id="$(cat "$cidfile")"
  printf '%s\n' "$container_id" >> "$created_ids"
  runtime_image_id="$(docker inspect --format '{{.Image}}' "$container_id")"
  python - "$snapshot_file" "$build_metadata" "$runtime_evidence" "$label" "$status" "$runtime_image_id" <<'PY'
import json, re, sys
snapshot_path, metadata_path, evidence_path, label, status, image_id = sys.argv[1:]
snapshot = json.load(open(snapshot_path, encoding="utf-8"))
metadata = json.load(open(metadata_path, encoding="utf-8"))
image = snapshot.get("image", {})
config_digest = metadata.get("containerimage.config.digest")
descriptor = metadata.get("containerimage.descriptor", {})
descriptor_digest = descriptor.get("digest")
docker_image_id = image.get("id")
if descriptor.get("mediaType") in (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
):
    platform = f"{image.get('os')}/{image.get('architecture')}"
    manifests = [item for item in image.get("manifests", []) if item.get("platform") == platform]
    if len(manifests) != 1:
        raise SystemExit("pre-test Docker index does not identify exactly one requested platform manifest")
inspected_descriptor = image.get("descriptor")
if inspected_descriptor is not None:
    if (
        inspected_descriptor.get("digest") != descriptor_digest
        or inspected_descriptor.get("media_type") != descriptor.get("mediaType")
        or inspected_descriptor.get("size") != descriptor.get("size")
    ):
        raise SystemExit("pre-test Docker descriptor differs from the Buildx output descriptor")
    if config_digest is not None and docker_image_id not in (config_digest, descriptor_digest):
        raise SystemExit("pre-test Docker image ID is unrelated to the Buildx config or output descriptor")
elif config_digest is not None and docker_image_id != config_digest:
    raise SystemExit(f"pre-test Docker ID {docker_image_id!r} has no typed relationship to the Buildx config digest")
elif config_digest is None:
    raise SystemExit("Buildx config digest is absent and Docker inspection exposes no output descriptor relationship")
if not re.fullmatch(r"sha256:[0-9a-f]{64}", docker_image_id or ""):
    raise SystemExit("pre-test Docker image ID is malformed")
if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
    raise SystemExit("runtime container image ID is malformed")
# The Buildx config digest can be absent on a containerd-backed Docker image
# store. In that case, the exact config digest is only independently known
# after the saved archive has been parsed. Record the runtime ID here and let
# container_image_identity.py verify it against the verified config,
# descriptor, and archive relationships before qualification can pass.
path = evidence_path
items = json.load(open(path, encoding="utf-8"))
items.append({"case": label, "exit_code": int(status), "container_image_id": image_id})
with open(path, "w", encoding="utf-8", newline="\n") as output:
    json.dump(items, output, indent=2, sort_keys=True)
    output.write("\n")
PY
}

test "$(docker image inspect "$image" --format '{{.Config.User}}')" = "65532:65532"
test "$(docker image inspect "$image" --format '{{index .Config.Labels "org.opencontainers.image.version"}}')" = "$expected_version"
test "$(docker image inspect "$image" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}')" = "$expected_revision"
test "$(docker image inspect "$image" --format '{{index .Config.Labels "org.opencontainers.image.licenses"}}')" = "LicenseRef-CloudAttack-Community-1.0"
version_cid="$work/version.cid"
set +e
version_output="$(docker run --cidfile "$version_cid" "${docker_args[@]}" "$image" version)"
version_status=$?
set -e
if [[ "$version_status" -ne 0 || ! -s "$version_cid" ]]; then
  echo "container version command failed with exit $version_status" >&2
  exit 1
fi
capture_runtime_identity version "$version_status" "$version_cid"
python -c 'import re,sys; version,revision,output=sys.argv[1:]; pattern=r"cloudattack version "+re.escape(version)+r" \(revision "+re.escape(revision)+r", built [^)]+\)"; raise SystemExit(0 if re.fullmatch(pattern, output) else 1)' "$expected_version" "$expected_revision" "$version_output"

container_id="$(docker create "$image" version)"
printf '%s\n' "$container_id" >> "$created_ids"
docker cp "$container_id:/LICENSE" "$work/LICENSE"
docker cp "$container_id:/THIRD_PARTY_NOTICES.md" "$work/THIRD_PARTY_NOTICES.md"
docker rm "$container_id" >/dev/null
cmp LICENSE "$work/LICENSE"
cmp THIRD_PARTY_NOTICES.md "$work/THIRD_PARTY_NOTICES.md"

run_case() {
  expected="$1"
  label="$2"
  shift
  shift
  cidfile="$work/$label.cid"
  set +e
  output="$(docker run --cidfile "$cidfile" "${docker_args[@]}" "$image" "$@" 2>&1)"
  status=$?
  set -e
  if [[ "$status" -ne "$expected" ]]; then
    printf 'container case expected exit %s, received %s\n%s\n' "$expected" "$status" "$output" >&2
    exit 1
  fi
  if [[ ! -s "$cidfile" ]]; then
    echo "container case $label did not retain a runtime identity" >&2
    exit 1
  fi
  capture_runtime_identity "$label" "$status" "$cidfile"
  printf '%s' "$output"
}

run_case 0 safe-all scan --terraform-plan /fixtures/safe-role.json --mode all --format json --redact-sensitive=true >/dev/null
report="$(run_case 0 report-only scan --terraform-plan /fixtures/findings.json --mode report-only --format json --redact-sensitive=true)"
if grep -E -q 'open-role|source-role|external-role|123456789012|999999999999' <<<"$report"; then
  echo "container report leaked identity-bearing fixture data" >&2
  exit 1
fi
run_case 1 new-or-changed scan --terraform-plan /fixtures/findings.json --mode new-or-changed --minimum-severity high --format json --redact-sensitive=true >/dev/null
run_case 1 all-block scan --terraform-plan /fixtures/findings.json --mode all --minimum-severity high --format json --redact-sensitive=true >/dev/null
run_case 1 incomplete-block scan --terraform-plan /fixtures/unknown-critical.json --mode report-only --incomplete-analysis block --format json --redact-sensitive=true >/dev/null
run_case 2 invalid-input scan --terraform-plan /fixtures/malformed.json --mode report-only --format json --redact-sensitive=true >/dev/null

echo "Container execution qualification passed with network disabled, read-only root, bounded memory/CPU/PIDs, and read-only fixture mount."
