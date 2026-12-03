package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cloudattack-community/internal/formatter"
)

func TestScanGateModesAndIncompletePolicy(t *testing.T) {
	plan := filepath.Join("..", "input", "testdata", "findings.json")
	for _, test := range []struct {
		mode string
		want int
	}{
		{mode: "report-only", want: 0},
		{mode: "new-or-changed", want: 1},
		{mode: "all", want: 1},
	} {
		t.Run(test.mode, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "report.json")
			status := runScan([]string{"--terraform-plan", plan, "--mode", test.mode, "--minimum-severity", "HIGH", "--evaluation-time", "2026-12-02T12:00:00Z", "--scan-id", "gate-matrix", "--format", "json", "--output", output})
			if status != test.want {
				t.Fatalf("mode %s returned %d, want %d", test.mode, status, test.want)
			}
			data, err := os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
			var report formatter.JSONReport
			if err := json.Unmarshal(data, &report); err != nil {
				t.Fatal(err)
			}
			if report.Gate.Mode != test.mode || report.Analysis.Status != "complete" {
				t.Fatalf("unexpected gate report: %#v %#v", report.Gate, report.Analysis)
			}
		})
	}

	unknown := filepath.Join("..", "input", "testdata", "unknown-critical.json")
	output := filepath.Join(t.TempDir(), "incomplete.json")
	status := runScan([]string{"--terraform-plan", unknown, "--mode", "report-only", "--incomplete-analysis", "report", "--format", "json", "--output", output})
	if status != 0 {
		t.Fatalf("explicit report incomplete policy should return 0, got %d", status)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var incomplete formatter.JSONReport
	if err := json.Unmarshal(data, &incomplete); err != nil {
		t.Fatal(err)
	}
	if incomplete.Analysis.Status != "incomplete" || incomplete.Gate.Decision != "passed" || len(incomplete.Analysis.Reasons) == 0 {
		t.Fatalf("explicit incomplete-report outcome must remain typed and visible: %#v %#v", incomplete.Analysis, incomplete.Gate)
	}
}

func TestScanDeterministicWithExplicitEvaluationContext(t *testing.T) {
	plan := filepath.Join("..", "input", "testdata", "findings.json")
	first := filepath.Join(t.TempDir(), "first.json")
	second := filepath.Join(t.TempDir(), "second.json")
	base := []string{"--terraform-plan", plan, "--mode", "all", "--minimum-severity", "HIGH", "--evaluation-time", "2026-12-02T12:00:00Z", "--scan-id", "deterministic-scan", "--redact-sensitive=true", "--format", "json"}
	firstArgs := append(append([]string{}, base...), "--output", first)
	secondArgs := append(append([]string{}, base...), "--output", second)
	if status := runScan(firstArgs); status != 1 {
		t.Fatalf("expected blocked first run, got %d", status)
	}
	if status := runScan(secondArgs); status != 1 {
		t.Fatalf("expected blocked second run, got %d", status)
	}
	left, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	right, err := os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}
	if string(left) != string(right) {
		t.Fatal("identical input and explicit evaluation context must produce byte-identical reports")
	}
	for _, sensitive := range []string{"open-role", "source-role", "external-role", "123456789012", "999999999999"} {
		if strings.Contains(string(left), sensitive) {
			t.Fatalf("redacted deterministic report contains %q", sensitive)
		}
	}
}

func TestScanRefusesToOverwriteItsInput(t *testing.T) {
	input := writeScanInput(t, `{"RoleDetailList":[]}`)
	before, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	if status := runScan([]string{"--input", input, "--format", "json", "--output", input}); status != 2 {
		t.Fatalf("report output must not overwrite scan input, got exit %d", status)
	}
	after, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("scan input changed after the output collision was rejected")
	}
}

func TestRepositoryConfigPrecedenceAndExplicitEvaluationTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".cloudattack.yml")
	config := "version: 1\ngate:\n  mode: all\n  minimum_severity: CRITICAL\n  incomplete_analysis: report\nprivacy:\n  telemetry: false\n  redact_sensitive_values: true\n"
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	policy, err := buildGatePolicy(scanOptions{configFile: path, configSet: true})
	if err != nil {
		t.Fatal(err)
	}
	if policy.Mode != "all" || policy.MinimumSeverity != "CRITICAL" || policy.IncompleteAnalysis != "report" || !policy.RedactSensitiveValues {
		t.Fatalf("configuration values were not applied: %#v", policy)
	}
	withFlags, err := buildGatePolicy(scanOptions{configFile: path, configSet: true, mode: "report-only", modeSet: true, minimumSeverity: "LOW", minimumSeveritySet: true, incompleteAnalysis: "block", incompleteAnalysisSet: true, evaluationTime: "2026-12-02T12:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if withFlags.Mode != "report-only" || withFlags.MinimumSeverity != "LOW" || withFlags.IncompleteAnalysis != "block" || withFlags.EvaluationTime.UTC().Format("2006-01-02T15:04:05Z07:00") != "2026-12-02T12:00:00Z" {
		t.Fatalf("explicit CLI policy or evaluation time did not override config: %#v", withFlags)
	}
}

func TestBaselineLifecycleAndFindingScopedExceptions(t *testing.T) {
	plan := filepath.Join("..", "input", "testdata", "findings.json")
	root := t.TempDir()
	baselineSource := filepath.Join(root, "baseline-source.json")
	status := runScan([]string{"--terraform-plan", plan, "--mode", "report-only", "--evaluation-time", "2026-12-02T12:00:00Z", "--scan-id", "baseline-seed", "--no-redact-sensitive", "--format", "json", "--output", baselineSource})
	if status != 0 {
		t.Fatalf("baseline source scan returned %d", status)
	}
	baselinePath := filepath.Join(root, ".cloudattack-baseline.json")
	if status := runBaseline([]string{"create", "--from-report", baselineSource, "--output", baselinePath}); status != 0 {
		t.Fatalf("baseline creation returned %d", status)
	}
	baselineStatus := runScan([]string{"--terraform-plan", plan, "--mode", "new-or-changed", "--minimum-severity", "HIGH", "--baseline", baselinePath, "--evaluation-time", "2026-12-02T12:00:00Z", "--scan-id", "baseline-compare", "--no-redact-sensitive", "--format", "json", "--output", filepath.Join(root, "compared.json")})
	if baselineStatus != 0 {
		t.Fatalf("unchanged supported baseline findings should not block new-or-changed mode: %d", baselineStatus)
	}

	var source formatter.JSONReport
	data, err := os.ReadFile(baselineSource)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &source); err != nil {
		t.Fatal(err)
	}
	if len(source.Findings) < 2 || source.Findings[0].FindingID == "" {
		t.Fatalf("fixture must produce multiple stable findings for exception scoping: %#v", source.Findings)
	}
	exceptionID := source.Findings[0].FindingID
	exceptionsFile := filepath.Join(root, "exceptions.json")
	exceptions := map[string]any{"version": 1, "exceptions": []map[string]string{{"finding_id": exceptionID, "reason": "Approved temporary exception for gate testing.", "expires_at": "2027-01-01T00:00:00Z"}}}
	exceptionData, err := json.Marshal(exceptions)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exceptionsFile, exceptionData, 0o600); err != nil {
		t.Fatal(err)
	}
	exceptionOutput := filepath.Join(root, "exception-report.json")
	status = runScan([]string{"--terraform-plan", plan, "--mode", "all", "--minimum-severity", "HIGH", "--exceptions", exceptionsFile, "--evaluation-time", "2026-12-02T12:00:00Z", "--scan-id", "exception-test", "--no-redact-sensitive", "--format", "json", "--output", exceptionOutput})
	if status != 1 {
		t.Fatalf("an exception for one of several findings must leave unrelated findings blocking, got %d", status)
	}
	data, err = os.ReadFile(exceptionOutput)
	if err != nil {
		t.Fatal(err)
	}
	var report formatter.JSONReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	var excepted, blocked bool
	for _, finding := range report.Findings {
		if finding.FindingID == exceptionID {
			excepted = finding.GateOutcome == "excepted" && finding.ExceptionReference != ""
		} else if finding.GateOutcome == "blocked" {
			blocked = true
		}
	}
	if !excepted || !blocked {
		t.Fatalf("exception must be exact-finding scoped and unrelated findings must remain visible: %#v", report.Findings)
	}

	redactedSource := filepath.Join(root, "redacted-source.json")
	runScan([]string{"--terraform-plan", plan, "--mode", "report-only", "--redact-sensitive=true", "--format", "json", "--output", redactedSource})
	if status := runBaseline([]string{"create", "--from-report", redactedSource, "--output", filepath.Join(root, "rejected-baseline.json")}); status != 2 {
		t.Fatalf("redacted report should not create a baseline, got %d", status)
	}
}
