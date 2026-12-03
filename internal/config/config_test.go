package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadVersionedRepositoryConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	content := "version: 1\ngate:\n  mode: new-or-changed\n  minimum_severity: HIGH\n  incomplete_analysis: block\nbaseline:\n  enabled: true\nexceptions:\n  enabled: true\n  require_reason: true\n  require_expiry: true\n  entries:\n    - finding_id: caf1_example\n      reason: reviewed risk\n      expires_at: \"2027-01-01T00:00:00Z\"\nprivacy:\n  telemetry: false\n  redact_sensitive_values: true\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	configuration, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if configuration.Version != 1 || configuration.Gate.Mode != "new-or-changed" || configuration.Baseline.Path != ".cloudattack-baseline.json" || len(configuration.Exceptions.Entries) != 1 {
		t.Fatalf("unexpected config: %#v", configuration)
	}
}

func TestLoadRejectsMalformedOrUnsafeConfiguration(t *testing.T) {
	tests := []struct{ name, input string }{
		{"unknown-field", "version: 1\nnetwork: true\n"},
		{"unsupported-reporting-field", "version: 1\nreporting:\n  formats: [html]\n"},
		{"unsupported-version", "version: 2\n"},
		{"telemetry", "version: 1\nprivacy:\n  telemetry: true\n"},
		{"anchor", "version: 1\ndefaults: &d {mode: report-only}\n"},
		{"multiple-documents", "version: 1\n---\nversion: 1\n"},
		{"weak-exception", "version: 1\nexceptions:\n  enabled: true\n  require_reason: false\n  require_expiry: true\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yml")
			if err := os.WriteFile(path, []byte(test.input), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := Load(path); err == nil {
				t.Fatal("expected configuration to be rejected")
			}
		})
	}
}

func TestLoadRejectsDepthBeyondSafetyLimit(t *testing.T) {
	var builder strings.Builder
	builder.WriteString("version: 1\nvalue:")
	for i := 0; i < MaxDepth+2; i++ {
		builder.WriteString("\n  value:")
	}
	builder.WriteString(" true\n")
	path := filepath.Join(t.TempDir(), "deep.yml")
	if err := os.WriteFile(path, []byte(builder.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(path); err == nil {
		t.Fatal("expected excessive YAML depth to fail")
	}
}

func TestLoadRejectsInvalidGateAndExceptionSemantics(t *testing.T) {
	tests := []struct{ name, input string }{
		{"invalid-mode", "version: 1\ngate:\n  mode: permissive\n"},
		{"invalid-severity", "version: 1\ngate:\n  minimum_severity: urgent\n"},
		{"invalid-incomplete-policy", "version: 1\ngate:\n  incomplete_analysis: ignore\n"},
		{"aliases", "version: 1\ngate: &g\n  mode: all\nbaseline: *g\n"},
		{"exceptions-disabled-with-entry", "version: 1\nexceptions:\n  entries:\n    - finding_id: caf1_one\n      reason: reviewed\n      expires_at: \"2027-01-01T00:00:00Z\"\n"},
		{"missing-exception-reason", "version: 1\nexceptions:\n  enabled: true\n  require_reason: true\n  require_expiry: true\n  entries:\n    - finding_id: caf1_one\n      reason: \"   \"\n      expires_at: \"2027-01-01T00:00:00Z\"\n"},
		{"duplicate-exception", "version: 1\nexceptions:\n  enabled: true\n  require_reason: true\n  require_expiry: true\n  entries:\n    - {finding_id: caf1_one, reason: first, expires_at: \"2027-01-01T00:00:00Z\"}\n    - {finding_id: caf1_one, reason: second, expires_at: \"2027-01-01T00:00:00Z\"}\n"},
		{"invalid-expiry", "version: 1\nexceptions:\n  enabled: true\n  require_reason: true\n  require_expiry: true\n  entries:\n    - finding_id: caf1_one\n      reason: reviewed\n      expires_at: yesterday\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yml")
			if err := os.WriteFile(path, []byte(test.input), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := Load(path); err == nil {
				t.Fatal("expected invalid configuration to be rejected")
			}
		})
	}
}

func TestLoadEnforcesFileSizeAndNodeLimits(t *testing.T) {
	tooLarge := filepath.Join(t.TempDir(), "oversized.yml")
	if err := os.WriteFile(tooLarge, []byte(strings.Repeat(" ", MaxFileSize+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(tooLarge); err == nil {
		t.Fatal("expected configuration over the file-size limit to be rejected")
	}

	var builder strings.Builder
	builder.WriteString("version: 1\nitems:\n")
	for i := 0; i < MaxNodes; i++ {
		builder.WriteString("  - item\n")
	}
	tooManyNodes := filepath.Join(t.TempDir(), "many-nodes.yml")
	if err := os.WriteFile(tooManyNodes, []byte(builder.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(tooManyNodes); err == nil {
		t.Fatal("expected configuration over the node-count limit to be rejected")
	}
}
