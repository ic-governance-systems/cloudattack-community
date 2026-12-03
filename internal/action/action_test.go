package action

import (
	"os"
	"strings"
	"testing"
)

func TestActionMetadataDeclaresContract(t *testing.T) {
	data, err := os.ReadFile("../../action.yml")
	if err != nil {
		t.Fatalf("read action metadata: %v", err)
	}
	metadata := string(data)
	for _, required := range []string{
		"name: CloudAttack Community",
		"using: composite",
		"terraform-plan:",
		"required: true",
		"fail-on:",
		"mode:",
		"evaluation-time:",
		"minimum-severity:",
		"engine-version:",
		"engine-sha256:",
		"engine-binary-path:",
		"engine-binary-sha256:",
		"engine-revision:",
		"redact-sensitive:",
		"actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5",
		"go-version: \"1.26.11\"",
		"format:",
		"default: sarif",
		"scan-id:",
		"repository:",
		"commit-sha:",
		"git-ref:",
		"pull-request:",
		"exit-code:",
		"go build -trimpath",
		"cd \"$GITHUB_ACTION_PATH\"",
		"--terraform-plan \"$PLAN_PATH\"",
		"--format \"$FORMAT\"",
		"--output \"$report_file\"",
		"--redact-sensitive=\"$REDACT_SENSITIVE\"",
		"--evaluation-time \"$EVALUATION_TIME\"",
		"[[ -n \"$MODE\" || -n \"$FAIL_ON\" ]] || cloudattack_args+=(--mode all)",
		"! -f \"$GITHUB_WORKSPACE/.cloudattack.yml\"",
		"a staged engine requires only its SHA-256 and exact source revision",
		"staged CloudAttack executable SHA-256 mismatch",
		"staged CloudAttack executable version or source revision mismatch",
		"scripts/extract-release-binary.py",
		"exit \"$status\"",
		"Remove temporary CloudAttack executable",
		"if: always()",
	} {
		if !strings.Contains(metadata, required) {
			t.Errorf("action metadata missing %q", required)
		}
	}
}

func TestStagedEngineIsVerifiedBeforeActionScan(t *testing.T) {
	data, err := os.ReadFile("../../action.yml")
	if err != nil {
		t.Fatalf("read action metadata: %v", err)
	}
	metadata := string(data)
	verified := strings.Index(metadata, "Install verified staged CloudAttack CLI")
	scan := strings.Index(metadata, "name: Run CloudAttack")
	if verified < 0 || scan < 0 || verified > scan {
		t.Fatal("staged engine validation must complete before the Action runs a scan")
	}
	for _, required := range []string{
		"sha256sum -- \"$ENGINE_BINARY_PATH\"",
		"ENGINE_REVISION",
		"install -m 0755 -- \"$ENGINE_BINARY_PATH\"",
	} {
		if !strings.Contains(metadata, required) {
			t.Errorf("staged engine validation is missing %q", required)
		}
	}
}

func TestActionPreservesReportAndExitFiles(t *testing.T) {
	data, err := os.ReadFile("../../action.yml")
	if err != nil {
		t.Fatalf("read action metadata: %v", err)
	}
	metadata := string(data)
	if !strings.Contains(metadata, "cloudattack.sarif") || !strings.Contains(metadata, "report_file=$report_file") {
		t.Fatal("action does not declare deterministic report preservation")
	}
	if !strings.Contains(metadata, "set +e") || !strings.Contains(metadata, "status=$?") || !strings.Contains(metadata, "exit_code=$status") {
		t.Fatal("action does not preserve the CLI exit status")
	}
}

func TestDogfoodWorkflowUsesLocalActionAndAlwaysUploadsSARIF(t *testing.T) {
	data, err := os.ReadFile("../../.github/workflows/cloudattack-fixture.yml")
	if err != nil {
		t.Fatalf("read dogfood workflow: %v", err)
	}
	workflow := string(data)
	for _, required := range []string{
		"uses: ./",
		"terraform-plan: internal/input/testdata/safe-role.json",
		"terraform-plan: internal/input/testdata/findings.json",
		"terraform-plan: internal/input/testdata/malformed.json",
		"fail-on: high",
		"format: sarif",
		"continue-on-error: true",
		"actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
		"if: ${{ always() }}",
		"github/codeql-action/upload-sarif@33d7b85da1a04171e211befe2c739303b9a4c066",
	} {
		if !strings.Contains(workflow, required) {
			t.Errorf("workflow missing %q", required)
		}
	}
}
