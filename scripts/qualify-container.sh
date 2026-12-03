#!/usr/bin/env bash
set -euo pipefail

image="${1:?usage: qualify-container.sh <image-ref> <expected-version> <expected-revision>}"
expected_version="${2:?usage: qualify-container.sh <image-ref> <expected-version> <expected-revision>}"
expected_revision="${3:?usage: qualify-container.sh <image-ref> <expected-version> <expected-revision>}"
fixture_dir="$(pwd)/internal/input/testdata"
work="$(mktemp -d "${TMPDIR:-/tmp}/cloudattack-container.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT
docker_args=(--rm --network none --read-only --cap-drop=ALL --security-opt no-new-privileges:true --memory 512m --cpus 1 --pids-limit 64 --mount "type=bind,src=$fixture_dir,dst=/fixtures,readonly")

test "$(docker image inspect "$image" --format '{{.Config.User}}')" = "65532:65532"
test "$(docker image inspect "$image" --format '{{index .Config.Labels "org.opencontainers.image.version"}}')" = "$expected_version"
test "$(docker image inspect "$image" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}')" = "$expected_revision"
test "$(docker image inspect "$image" --format '{{index .Config.Labels "org.opencontainers.image.licenses"}}')" = "LicenseRef-CloudAttack-Community-1.0"
version_output="$(docker run "${docker_args[@]}" "$image" version)"
python -c 'import re,sys; version,revision,output=sys.argv[1:]; pattern=r"cloudattack version "+re.escape(version)+r" \(revision "+re.escape(revision)+r", built [^)]+\)"; raise SystemExit(0 if re.fullmatch(pattern, output) else 1)' "$expected_version" "$expected_revision" "$version_output"

container_id="$(docker create "$image" version)"
docker cp "$container_id:/LICENSE" "$work/LICENSE"
docker cp "$container_id:/THIRD_PARTY_NOTICES.md" "$work/THIRD_PARTY_NOTICES.md"
docker rm "$container_id" >/dev/null
cmp LICENSE "$work/LICENSE"
cmp THIRD_PARTY_NOTICES.md "$work/THIRD_PARTY_NOTICES.md"

run_case() {
  expected="$1"
  shift
  set +e
  output="$(docker run "${docker_args[@]}" "$image" "$@" 2>&1)"
  status=$?
  set -e
  if [[ "$status" -ne "$expected" ]]; then
    printf 'container case expected exit %s, received %s\n%s\n' "$expected" "$status" "$output" >&2
    exit 1
  fi
  printf '%s' "$output"
}

run_case 0 scan --terraform-plan /fixtures/safe-role.json --mode all --format json --redact-sensitive=true >/dev/null
report="$(run_case 0 scan --terraform-plan /fixtures/findings.json --mode report-only --format json --redact-sensitive=true)"
if grep -E -q 'open-role|source-role|external-role|123456789012|999999999999' <<<"$report"; then
  echo "container report leaked identity-bearing fixture data" >&2
  exit 1
fi
run_case 1 scan --terraform-plan /fixtures/findings.json --mode new-or-changed --minimum-severity high --format json --redact-sensitive=true >/dev/null
run_case 1 scan --terraform-plan /fixtures/findings.json --mode all --minimum-severity high --format json --redact-sensitive=true >/dev/null
run_case 1 scan --terraform-plan /fixtures/unknown-critical.json --mode report-only --incomplete-analysis block --format json --redact-sensitive=true >/dev/null
run_case 2 scan --terraform-plan /fixtures/malformed.json --mode report-only --format json --redact-sensitive=true >/dev/null

echo "Container execution qualification passed with network disabled, read-only root, bounded memory/CPU/PIDs, and read-only fixture mount."
