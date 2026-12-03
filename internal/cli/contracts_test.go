package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cloudattack-community/internal/formatter"
	"cloudattack-community/internal/models"
)

func TestExecuteDispatchesVersionHelpUnknownAndSubcommands(t *testing.T) {
	original := os.Args
	t.Cleanup(func() { os.Args = original })
	tests := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"help", []string{"cloudattack"}, 2, "Usage:"},
		{"version", []string{"cloudattack", "version"}, 0, "cloudattack version"},
		{"unknown", []string{"cloudattack", "unknown"}, 2, ""},
		{"scan", []string{"cloudattack", "scan"}, 2, ""},
		{"baseline", []string{"cloudattack", "baseline"}, 2, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			os.Args = test.args
			output := captureStdout(t, func() {
				if code := Execute(); code != test.code {
					t.Fatalf("Execute() = %d, want %d", code, test.code)
				}
			})
			if test.want != "" && !strings.Contains(output, test.want) {
				t.Fatalf("Execute output omitted %q: %s", test.want, output)
			}
		})
	}
}

func TestGetFlagValueSupportsBothSpellings(t *testing.T) {
	for _, test := range []struct {
		args []string
		want string
	}{
		{[]string{"--input", "plan.json"}, "plan.json"},
		{[]string{"--input=plan.json"}, "plan.json"},
		{[]string{"--other", "x"}, ""},
		{[]string{"--input"}, ""},
	} {
		if got := getFlagValue(test.args, "--input"); got != test.want {
			t.Errorf("getFlagValue(%v) = %q, want %q", test.args, got, test.want)
		}
	}
}

func TestScanOptionValidationRejectsMalformedControls(t *testing.T) {
	for _, args := range [][]string{
		{"--input", "x", "--mode", "strict"},
		{"--input", "x", "--minimum-severity", "none"},
		{"--input", "x", "--incomplete-analysis", "ignore"},
		{"--input", "x", "--evaluation-time", "tomorrow"},
		{"--input", "x", "--config="},
		{"--input", "x", "--baseline="},
		{"--input", "x", "--exceptions="},
		{"--input", "x", "--output="},
		{"--input", "x", "--redact-sensitive=maybe"},
		{"--input", "x", "--no-redact-sensitive=true"},
		{"--input", "x", "--mode"},
		{"--input", "x", "--minimum-severity"},
		{"--input", "x", "--incomplete-analysis"},
		{"--input", "x", "--evaluation-time"},
		{"--input", "x", "--config"},
		{"--input", "x", "--baseline"},
		{"--input", "x", "--exceptions"},
		{"--input", "x", "--output"},
	} {
		if _, err := parseScanOptions(args); err == nil {
			t.Errorf("parseScanOptions accepted malformed arguments %v", args)
		}
	}
	options, err := parseScanOptions([]string{"--input", "x", "--redact-sensitive", "--no-redact-sensitive"})
	if err != nil || !options.redactSensitiveSet || options.redactSensitive {
		t.Fatalf("explicit redaction controls did not resolve to disabled: %#v %v", options, err)
	}
}

func TestScanOutputIsAtomicAndCannotReplaceInput(t *testing.T) {
	inputPath := writeScanInput(t, `{"RoleDetailList":[]}`)
	if code := runScan([]string{"--input", inputPath, "--output", inputPath}); code != 2 {
		t.Fatalf("scan unexpectedly replaced its input, exit=%d", code)
	}
	missing := filepath.Join(t.TempDir(), "missing.json")
	if code := runScan([]string{"--input", missing}); code != 2 {
		t.Fatalf("missing input returned %d, want execution error", code)
	}

	outputPath := filepath.Join(t.TempDir(), "report.json")
	var exitCode int
	stdout := captureStdout(t, func() {
		exitCode = runScan([]string{"--input", inputPath, "--format", "json", "--evaluation-time", "2026-12-02T12:00:00Z", "--scan-id", "output-contract", "--output", outputPath})
	})
	if exitCode != 0 || strings.TrimSpace(stdout) != "" {
		t.Fatalf("report should be written to file only, exit=%d output=%q", exitCode, stdout)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	var report formatter.JSONReport
	if err := json.Unmarshal(data, &report); err != nil || report.Provenance == nil || report.Provenance.ScanID != "output-contract" {
		t.Fatalf("atomic JSON report is invalid: %#v %v", report, err)
	}
	if code := runScan([]string{"--input", inputPath, "--output", t.TempDir()}); code != 2 {
		t.Fatalf("directory report destination returned %d, want error", code)
	}
}

func TestBaselineCreateRejectsInvalidReportsAndOptions(t *testing.T) {
	root := t.TempDir()
	for _, args := range [][]string{
		{},
		{"--unknown", "x"},
		{"--from-report"},
		{"--from-report", "x"},
		{"--from-report", "x", "--output"},
		{"--from-report=", "--output", "x"},
	} {
		if _, _, err := parseBaselineCreateOptions(args); err == nil {
			t.Errorf("baseline option parser accepted %v", args)
		}
	}
	if runBaseline(nil) != 2 || runBaseline([]string{"wrong"}) != 2 {
		t.Fatal("empty or unknown baseline command should fail")
	}
	if runBaseline([]string{"create", "--from-report", filepath.Join(root, "missing.json"), "--output", filepath.Join(root, "out.json")}) != 2 {
		t.Fatal("missing baseline report should fail")
	}

	valid := formatter.JSONReport{SchemaVersion: "1.2", Tool: formatter.JSONTool{Version: "dev"}, Analysis: models.AnalysisCompleteness{Status: "complete"}}
	valid.Findings = []formatter.JSONFinding{{FindingID: "caf1_valid", IdentityStatus: "stable", RuleID: "passrole-risk", RuleVersion: "1", Severity: "HIGH"}}
	base, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	invalidReports := []string{
		"{bad",
		string(base) + ` {}`,
		strings.Replace(string(base), `"1.2"`, `"1.1"`, 1),
		strings.Replace(string(base), `"complete"`, `"incomplete"`, 1),
		strings.Replace(string(base), `"dev"`, `""`, 1),
		strings.Replace(string(base), `"sensitive_values_redacted":false`, `"sensitive_values_redacted":true`, 1),
		strings.Replace(string(base), `"identity_status":"stable"`, `"identity_status":"unstable"`, 1),
	}
	for index, content := range invalidReports {
		path := filepath.Join(root, "invalid-"+string(rune('a'+index))+".json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if runBaseline([]string{"create", "--from-report", path, "--output", filepath.Join(root, "out-"+string(rune('a'+index))+".json")}) != 2 {
			t.Errorf("baseline accepted invalid report case %d", index)
		}
	}

	path := filepath.Join(root, "valid.json")
	if err := os.WriteFile(path, base, 0o600); err != nil {
		t.Fatal(err)
	}
	if runBaseline([]string{"create", "--from-report", path, "--output", root}) != 2 {
		t.Fatal("baseline write to a directory should fail")
	}
}

func TestBuildGatePolicyLoadsRelativeBaselineAndConfiguredExceptions(t *testing.T) {
	root := t.TempDir()
	baseline := `{"schema_version":"1.0","engine_version":"dev","report_schema":"1.2","findings":[]}`
	if err := os.WriteFile(filepath.Join(root, ".cloudattack-baseline.json"), []byte(baseline), 0o600); err != nil {
		t.Fatal(err)
	}
	configLines := []string{
		"version: 1", "gate:", "  mode: new-or-changed", "  minimum_severity: medium", "  incomplete_analysis: block",
		"baseline:", "  enabled: true", "exceptions:", "  enabled: true", "  require_reason: true", "  require_expiry: true", "  entries:",
		"    - finding_id: caf1_exact", "      reason: reviewed change", "      expires_at: \"2027-01-01T00:00:00Z\"",
		"privacy:", "  telemetry: false", "  redact_sensitive_values: true", "",
	}
	configPath := filepath.Join(root, ".cloudattack.yml")
	if err := os.WriteFile(configPath, []byte(strings.Join(configLines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	options := scanOptions{configFile: configPath, configSet: true, evaluationTime: "2026-12-02T12:00:00Z"}
	policy, err := buildGatePolicy(options)
	if err != nil {
		t.Fatal(err)
	}
	if policy.Mode != "new-or-changed" || policy.MinimumSeverity != "MEDIUM" || policy.Baseline == nil || policy.BaselineReference == "" || len(policy.Exceptions) != 1 || !policy.RedactSensitiveValues {
		t.Fatalf("configuration, relative baseline or exception values were not applied: %#v", policy)
	}
	repeated, err := buildGatePolicy(options)
	if err != nil || repeated.PolicyFingerprint != policy.PolicyFingerprint {
		t.Fatalf("identical explicit policy context changed fingerprint: %#v %v", repeated, err)
	}
	if _, err := buildGatePolicy(scanOptions{configFile: filepath.Join(root, "missing.yml"), configSet: true}); err == nil {
		t.Fatal("unreadable explicit configuration should fail")
	}
}
