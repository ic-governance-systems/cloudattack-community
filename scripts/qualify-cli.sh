#!/usr/bin/env bash
set -euo pipefail

binary="${1:?usage: qualify-cli.sh <cloudattack-binary>}"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
common=(--terraform-plan internal/input/testdata/findings.json --minimum-severity high --incomplete-analysis block --evaluation-time 2026-01-01T00:00:00Z --scan-id qualification-stable --redact-sensitive=true --format json)

expect_status() {
  expected="$1"
  stdout="$2"
  stderr="$3"
  shift 3
  set +e
  "$@" >"$stdout" 2>"$stderr"
  actual=$?
  set -e
  if [[ "$actual" -ne "$expected" ]]; then
    printf 'expected exit %s, received %s for:' "$expected" "$actual" >&2
    printf ' %q' "$@" >&2
    printf '\n' >&2
    cat "$stderr" >&2
    exit 1
  fi
}

expect_status 0 "$work/safe.stdout" "$work/safe.stderr" \
  "$binary" scan --terraform-plan internal/input/testdata/safe-role.json --mode all \
  --minimum-severity high --evaluation-time 2026-01-01T00:00:00Z \
  --scan-id safe-fixture --format json --output "$work/safe.json"

expect_status 1 "$work/first.stdout" "$work/first.stderr" \
  "$binary" scan "${common[@]}" --mode all --output "$work/first.json"
expect_status 1 "$work/second.stdout" "$work/second.stderr" \
  "$binary" scan "${common[@]}" --mode all --output "$work/second.json"
cmp "$work/first.json" "$work/second.json"
if grep -E -q 'open-role|source-role|external-role|123456789012|999999999999' "$work/first.json"; then
  echo "sanitised report contains identity-bearing fixture data" >&2
  exit 1
fi
python3 - "$work/first.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report["schema_version"] == "1.2"
assert report["privacy"]["sensitive_values_redacted"] is True
assert report["analysis"]["status"] == "complete"
assert report["gate"]["decision"] == "blocked"
assert any(f["finding_id"] and f["rule_version"] and f["change_id"] for f in report["findings"])
PY

expect_status 0 "$work/report-only.stdout" "$work/report-only.stderr" \
  "$binary" scan "${common[@]}" --mode report-only --output "$work/report-only.json"
expect_status 1 "$work/new-or-changed.stdout" "$work/new-or-changed.stderr" \
  "$binary" scan "${common[@]}" --mode new-or-changed --output "$work/new-or-changed.json"
expect_status 1 "$work/all.stdout" "$work/all.stderr" \
  "$binary" scan "${common[@]}" --mode all --output "$work/all.json"

expect_status 1 "$work/incomplete.stdout" "$work/incomplete.stderr" \
  "$binary" scan --terraform-plan internal/input/testdata/unknown-critical.json \
  --mode report-only --incomplete-analysis block --format json --output "$work/incomplete.json"
python3 - "$work/incomplete.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report["analysis"]["status"] == "incomplete"
assert report["gate"]["decision"] == "blocked"
PY

expect_status 2 "$work/invalid.json" "$work/invalid.stderr" \
  "$binary" scan --terraform-plan internal/input/testdata/malformed.json \
  --mode report-only --format json --output "$work/invalid.json"
test ! -s "$work/invalid.json"

python3 - "$work/safe.json" "$work/report-only.json" "$work/new-or-changed.json" "$work/all.json" <<'PY'
import json, sys
safe, report_only, new_or_changed, all_mode = [json.load(open(path, encoding="utf-8")) for path in sys.argv[1:]]
assert safe["gate"]["decision"] == "passed"
assert report_only["gate"]["decision"] == "passed" and report_only["findings"]
assert new_or_changed["gate"]["decision"] == "blocked"
assert all_mode["gate"]["decision"] == "blocked"
PY

for report in "$work/safe.json" "$work/report-only.json" "$work/new-or-changed.json" "$work/all.json" "$work/incomplete.json"; do
  if grep -E -q 'open-role|source-role|external-role|123456789012|999999999999' "$report"; then
    echo "sanitised report contains identity-bearing fixture data: $report" >&2
    exit 1
  fi
done

echo "CLI integration qualification passed: safe, blocked, report-only, new-or-changed, incomplete, invalid, privacy, and deterministic output."
