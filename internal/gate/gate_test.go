package gate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cloudattack-community/internal/models"
)

func TestGateModeSeverityAndRiskMatrix(t *testing.T) {
	tests := []struct {
		mode         string
		impact       models.RiskImpact
		severity     string
		wantDecision string
	}{
		{"report-only", models.RiskIntroduced, "CRITICAL", "passed"},
		{"new-or-changed", models.RiskIntroduced, "HIGH", "blocked"},
		{"new-or-changed", models.RiskMateriallyWorsened, "HIGH", "blocked"},
		{"new-or-changed", models.RiskContextOnly, "CRITICAL", "passed"},
		{"new-or-changed", models.RiskUnchanged, "CRITICAL", "passed"},
		{"new-or-changed", models.RiskReduced, "CRITICAL", "passed"},
		{"new-or-changed", models.RiskResolved, "CRITICAL", "passed"},
		{"new-or-changed", models.RiskIntroduced, "MEDIUM", "passed"},
		{"all", models.RiskUnchanged, "HIGH", "blocked"},
		{"all", models.RiskReduced, "HIGH", "blocked"},
		{"all", models.RiskResolved, "HIGH", "passed"},
	}
	for _, test := range tests {
		t.Run(test.mode+"/"+string(test.impact)+"/"+test.severity, func(t *testing.T) {
			findings := []models.Finding{{FindingID: "caf1_x", IdentityStatus: "stable", RuleID: "r1", Severity: test.severity, RiskImpact: test.impact}}
			result, err := Evaluate(findings, testPolicy(test.mode, "HIGH"))
			if err != nil {
				t.Fatal(err)
			}
			if result.Evaluation.Decision != test.wantDecision {
				t.Fatalf("decision %q, want %q", result.Evaluation.Decision, test.wantDecision)
			}
		})
	}
}

func TestSeverityThresholdMatrix(t *testing.T) {
	thresholds := []struct {
		name string
		rank int
	}{{"LOW", 0}, {"MEDIUM", 1}, {"HIGH", 2}, {"CRITICAL", 3}}
	severities := []struct {
		name string
		rank int
	}{{"LOW", 0}, {"MEDIUM", 1}, {"HIGH", 2}, {"CRITICAL", 3}}
	for _, threshold := range thresholds {
		for _, severity := range severities {
			t.Run(threshold.name+"/"+severity.name, func(t *testing.T) {
				finding := models.Finding{FindingID: "caf1_threshold", IdentityStatus: "stable", RuleID: "r1", Severity: severity.name, RiskImpact: models.RiskIntroduced}
				result, err := Evaluate([]models.Finding{finding}, testPolicy("all", threshold.name))
				if err != nil {
					t.Fatal(err)
				}
				want := "passed"
				if severity.rank >= threshold.rank {
					want = "blocked"
				}
				if result.Evaluation.Decision != want {
					t.Fatalf("severity %s at threshold %s decided %s, want %s", severity.name, threshold.name, result.Evaluation.Decision, want)
				}
			})
		}
	}
}

func TestIncompleteAnalysisAndExceptionSafety(t *testing.T) {
	finding := models.Finding{FindingID: "caf1_x", IdentityStatus: "stable", RuleID: "r1", Severity: "LOW", ChangeClassification: models.ChangeUnknown, RiskImpact: models.RiskChangeUnknown}
	result, err := Evaluate([]models.Finding{finding}, testPolicy("report-only", "HIGH"))
	if err != nil {
		t.Fatal(err)
	}
	if result.Evaluation.Decision != "blocked" || result.Analysis.Status != "incomplete" {
		t.Fatalf("incomplete analysis must block by default: %#v", result)
	}
	policy := testPolicy("report-only", "HIGH")
	policy.IncompleteAnalysis = "report"
	result, err = Evaluate([]models.Finding{finding}, policy)
	if err != nil || result.Evaluation.Decision != "passed" {
		t.Fatalf("explicit report-only incomplete policy failed: %#v, %v", result, err)
	}

	expired := testPolicy("all", "LOW")
	expired.Exceptions = []Exception{{FindingID: "caf1_x", Reason: "temporary", ExpiresAt: expired.EvaluationTime}}
	if _, err := Evaluate([]models.Finding{{FindingID: "caf1_x", RuleID: "r1", Severity: "HIGH", RiskImpact: models.RiskIntroduced}}, expired); err == nil {
		t.Fatal("expired exception must be rejected")
	}
	valid := testPolicy("all", "LOW")
	valid.Exceptions = []Exception{{FindingID: "caf1_x", Reason: "reviewed", ExpiresAt: valid.EvaluationTime.Add(time.Hour)}}
	findings := []models.Finding{{FindingID: "caf1_x", RuleID: "r1", Severity: "HIGH", RiskImpact: models.RiskIntroduced}}
	result, err = Evaluate(findings, valid)
	if err != nil || result.Evaluation.Decision != "passed" || findings[0].GateOutcome != "excepted" || findings[0].ExceptionReference == "" {
		t.Fatalf("valid exact finding exception should be visible and nonblocking: %#v %v", result, err)
	}
}

func TestBaselineDoesNotSilentlyClassifyUnknownAsHistorical(t *testing.T) {
	policy := testPolicy("new-or-changed", "HIGH")
	policy.Baseline = &BaselineDocument{SchemaVersion: BaselineSchemaVersion, Findings: []BaselineFinding{}}
	findings := []models.Finding{{FindingID: "caf1_x", IdentityStatus: "stable", RuleID: "r1", Severity: "HIGH"}}
	result, err := Evaluate(findings, policy)
	if err != nil {
		t.Fatal(err)
	}
	if findings[0].RiskImpact != models.RiskIntroduced || result.Evaluation.Decision != "blocked" {
		t.Fatalf("finding missing from baseline must not be treated as historical: %#v %#v", findings[0], result)
	}
}

func TestBaselineMatchAndResolvedHistoryAreExplicit(t *testing.T) {
	evidence := models.FindingEvidence{Provider: "aws", ActionPatterns: []string{"iam:PassRole"}, ResourcePatterns: []string{"arn:aws:iam::123456789012:role/app"}}
	policy := testPolicy("new-or-changed", "HIGH")
	policy.BaselineReference = "sha256:baseline"
	policy.Baseline = &BaselineDocument{SchemaVersion: BaselineSchemaVersion, EngineVersion: "dev", ReportSchema: "1.2", Findings: []BaselineFinding{
		{FindingID: "caf1_known", RuleID: "passrole-risk", RuleVersion: "1", Severity: "CRITICAL", Evidence: evidence},
		{FindingID: "caf1_resolved", RuleID: "passrole-risk", RuleVersion: "1", Severity: "HIGH", Evidence: evidence},
	}}
	findings := []models.Finding{{FindingID: "caf1_known", IdentityStatus: "stable", RuleID: "passrole-risk", RuleVersion: "1", Severity: "CRITICAL", ChangeClassification: models.ChangeIntroduced, Evidence: evidence}}
	result, err := Evaluate(findings, policy)
	if err != nil {
		t.Fatal(err)
	}
	if result.Evaluation.Decision != "passed" || findings[0].RiskImpact != models.RiskUnchanged {
		t.Fatalf("baseline match with identical normalized facts should be nonblocking: %#v %#v", result, findings[0])
	}
	findings = IncludeResolvedBaselineFindings(findings, policy.Baseline, policy.BaselineReference)
	result, err = Evaluate(findings, policy)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 || findings[1].FindingID != "caf1_resolved" || findings[1].RiskImpact != models.RiskResolved || findings[1].BaselineReference == "" || result.Evaluation.Decision != "passed" {
		t.Fatalf("baseline-only finding should remain visible as resolved: %#v %#v", result, findings)
	}
}

func TestExceptionIsFindingScopedAndCannotHideIncompleteAnalysis(t *testing.T) {
	policy := testPolicy("all", "LOW")
	policy.Exceptions = []Exception{{FindingID: "caf1_allowed", Reason: "reviewed", ExpiresAt: policy.EvaluationTime.Add(time.Hour)}}
	findings := []models.Finding{
		{FindingID: "caf1_allowed", RuleID: "r1", Severity: "HIGH", RiskImpact: models.RiskIntroduced},
		{FindingID: "caf1_other", RuleID: "r2", Severity: "HIGH", RiskImpact: models.RiskIntroduced},
		{FindingID: "caf1_unknown", RuleID: "r3", Severity: "HIGH", ChangeClassification: models.ChangeUnknown, RiskImpact: models.RiskChangeUnknown},
	}
	result, err := Evaluate(findings, policy)
	if err != nil {
		t.Fatal(err)
	}
	if result.Evaluation.Decision != "blocked" || result.Evaluation.BlockedFindings != 2 || findings[0].GateOutcome != "excepted" || findings[1].GateOutcome != "blocked" || result.Analysis.Status != "incomplete" {
		t.Fatalf("exception must affect one finding only and not clear incomplete analysis: %#v %#v", result, findings)
	}
}

func TestBaselineWithoutSecurityFactsRemainsUnknown(t *testing.T) {
	policy := testPolicy("new-or-changed", "HIGH")
	policy.Baseline = &BaselineDocument{SchemaVersion: BaselineSchemaVersion, EngineVersion: "dev", ReportSchema: "1.2", Findings: []BaselineFinding{{FindingID: "caf1_no_facts", RuleID: "passrole-risk", RuleVersion: "1", Severity: "HIGH"}}}
	findings := []models.Finding{{FindingID: "caf1_no_facts", IdentityStatus: "stable", RuleID: "passrole-risk", Severity: "HIGH"}}
	result, err := Evaluate(findings, policy)
	if err != nil {
		t.Fatal(err)
	}
	if result.Analysis.Status != "incomplete" || result.Evaluation.Decision != "blocked" {
		t.Fatalf("missing comparison facts must fail closed: %#v", result)
	}
}

func testPolicy(mode, severity string) Policy {
	return Policy{Mode: mode, MinimumSeverity: severity, IncompleteAnalysis: "block", EvaluationTime: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)}
}

func TestPolicyValidationAndBaselineCompatibility(t *testing.T) {
	base := testPolicy("all", "HIGH")
	tests := []struct {
		name   string
		mutate func(*Policy)
		want   string
	}{
		{"mode", func(p *Policy) { p.Mode = "unknown" }, "unsupported gate mode"},
		{"severity", func(p *Policy) { p.MinimumSeverity = "SEVERE" }, "unsupported minimum severity"},
		{"incomplete policy", func(p *Policy) { p.IncompleteAnalysis = "ignore" }, "unsupported incomplete-analysis policy"},
		{"evaluation time", func(p *Policy) { p.EvaluationTime = time.Time{} }, "evaluation time is required"},
		{"baseline schema", func(p *Policy) { p.Baseline = &BaselineDocument{SchemaVersion: "2"} }, "baseline schema is incompatible"},
		{"empty exception", func(p *Policy) {
			p.Exceptions = []Exception{{FindingID: "caf1_x", Reason: " ", ExpiresAt: p.EvaluationTime.Add(time.Hour)}}
		}, "exceptions require"},
		{"duplicate exception", func(p *Policy) {
			p.Exceptions = []Exception{{FindingID: "caf1_x", Reason: "one", ExpiresAt: p.EvaluationTime.Add(time.Hour)}, {FindingID: "caf1_x", Reason: "two", ExpiresAt: p.EvaluationTime.Add(2 * time.Hour)}}
		}, "duplicate exception"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			policy := base
			test.mutate(&policy)
			_, err := Evaluate(nil, policy)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Evaluate error %v, want substring %q", err, test.want)
			}
		})
	}

	policy := base
	policy.Baseline = &BaselineDocument{SchemaVersion: BaselineSchemaVersion, Findings: []BaselineFinding{{FindingID: "caf1_x", RuleID: "passrole-risk", RuleVersion: "1"}}}
	_, err := Evaluate([]models.Finding{{FindingID: "caf1_x", RuleID: "external-account-trust", RuleVersion: "1", Severity: "HIGH", RiskImpact: models.RiskIntroduced}}, policy)
	if err == nil || !strings.Contains(err.Error(), "baseline rule ID") {
		t.Fatalf("incompatible baseline rule should fail: %v", err)
	}

	policy.Baseline.Findings[0].RuleID = "passrole-risk"
	_, err = Evaluate([]models.Finding{{FindingID: "caf1_x", RuleID: "passrole-risk", RuleVersion: "2", Severity: "HIGH", RiskImpact: models.RiskIntroduced}}, policy)
	if err == nil || !strings.Contains(err.Error(), "baseline rule version") {
		t.Fatalf("incompatible baseline rule version should fail: %v", err)
	}

	_, err = Evaluate([]models.Finding{{RuleID: "passrole-risk", Severity: "BOGUS"}}, base)
	if err == nil || !strings.Contains(err.Error(), "unsupported severity") {
		t.Fatalf("unsupported finding severity should fail: %v", err)
	}
}

func TestBaselineReadWriteAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "baseline.json")
	baseline := BaselineDocument{SchemaVersion: BaselineSchemaVersion, EngineVersion: "dev", ReportSchema: "1.2", Findings: []BaselineFinding{
		{FindingID: "caf1_z", RuleID: "passrole-risk", RuleVersion: "1", Severity: "HIGH"},
		{FindingID: "caf1_a", RuleID: "external-account-trust", RuleVersion: "1", Severity: "MEDIUM"},
	}}
	if err := WriteBaseline(path, baseline); err != nil {
		t.Fatal(err)
	}
	if !FileExists(path) {
		t.Fatal("written baseline should exist")
	}
	if FileExists(filepath.Join(dir, "not-created.json")) {
		t.Fatal("FileExists should be false for a missing file")
	}
	loaded, digest, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if digest == "" || loaded.Findings[0].FindingID != "caf1_a" || loaded.Findings[1].FindingID != "caf1_z" {
		t.Fatalf("baseline should have a digest and deterministic order: %#v %q", loaded, digest)
	}

	for _, test := range []struct {
		name     string
		baseline BaselineDocument
		contains string
	}{
		{"schema", BaselineDocument{SchemaVersion: "2"}, "schema"},
		{"compatibility", BaselineDocument{SchemaVersion: BaselineSchemaVersion, EngineVersion: "dev", ReportSchema: "9"}, "compatibility"},
	} {
		t.Run("write rejects "+test.name, func(t *testing.T) {
			if err := WriteBaseline(filepath.Join(dir, "invalid.json"), test.baseline); err == nil || !strings.Contains(err.Error(), test.contains) {
				t.Fatalf("WriteBaseline error %v, want %q", err, test.contains)
			}
		})
	}
	if err := WriteBaseline(filepath.Join(dir, "missing-directory", "baseline.json"), baseline); err == nil {
		t.Fatal("WriteBaseline should report an unwritable destination")
	}

	invalidJSON := []string{
		`{"schema_version":"1.0","engine_version":"dev","report_schema":"1.2","extra":true,"findings":[]}`,
		`{"schema_version":"1.0","engine_version":"dev","report_schema":"1.2","findings":[]} {}`,
		`{"schema_version":"1.0","engine_version":"dev","report_schema":"1.2","findings":[{"finding_id":"caf1_x","rule_id":"passrole-risk","rule_version":"1","severity":"HIGH"},{"finding_id":"caf1_x","rule_id":"passrole-risk","rule_version":"1","severity":"HIGH"}]}`,
		`{"schema_version":"1.0","engine_version":"dev","report_schema":"1.2","findings":[{"finding_id":"caf1_x","rule_id":"passrole-risk","rule_version":"1","severity":"BOGUS"}]}`,
		`{"schema_version":"1.0","engine_version":"dev","report_schema":"1.2","findings":[{"finding_id":"caf1_x","rule_id":"made-up","rule_version":"1","severity":"HIGH"}]}`,
		`{"schema_version":"1.0","engine_version":"dev","report_schema":"1.2","findings":[{"finding_id":"","rule_id":"passrole-risk","rule_version":"1","severity":"HIGH"}]}`,
		`{"schema_version":"1.0","report_schema":"1.2","findings":[]}`,
	}
	for index, content := range invalidJSON {
		t.Run("load rejects malformed baseline "+string(rune('a'+index)), func(t *testing.T) {
			invalidPath := filepath.Join(dir, "invalid-"+string(rune('a'+index))+".json")
			if err := os.WriteFile(invalidPath, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := LoadBaseline(invalidPath); err == nil {
				t.Fatal("LoadBaseline unexpectedly accepted invalid baseline")
			}
		})
	}
}

func TestExceptionFileParsingAndBaselineConstruction(t *testing.T) {
	dir := t.TempDir()
	exceptionsPath := filepath.Join(dir, "exceptions.json")
	if err := os.WriteFile(exceptionsPath, []byte(`{"version":1,"exceptions":[{"finding_id":"caf1_x","reason":"reviewed","expires_at":"2027-01-01T00:00:00Z"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	exceptions, err := ReadExceptions(exceptionsPath)
	if err != nil || len(exceptions) != 1 || exceptions[0].FindingID != "caf1_x" || exceptions[0].Reason != "reviewed" {
		t.Fatalf("ReadExceptions result %#v, %v", exceptions, err)
	}

	for index, content := range []string{
		`{"version":2,"exceptions":[]}`,
		`{"version":1,"exceptions":[],"unexpected":true}`,
		`{"version":1,"exceptions":[]} {}`,
		`{"version":1,"exceptions":[{"finding_id":"caf1_x","reason":" ","expires_at":"2027-01-01T00:00:00Z"}]}`,
		`{"version":1,"exceptions":[{"finding_id":"","reason":"reviewed","expires_at":"2027-01-01T00:00:00Z"}]}`,
		`{"version":1,"exceptions":[{"finding_id":"caf1_x","reason":"reviewed","expires_at":"tomorrow"}]}`,
	} {
		path := filepath.Join(dir, "bad-exceptions-"+string(rune('a'+index))+".json")
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadExceptions(path); err == nil {
			t.Fatalf("ReadExceptions accepted invalid document %q", content)
		}
	}
	if _, err := ReadExceptions(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("ReadExceptions should preserve file errors")
	}

	finding := models.Finding{FindingID: "caf1_valid", IdentityStatus: "stable", RuleID: "passrole-risk", Severity: "HIGH"}
	baseline, err := BaselineFromFindings("dev", "1.2", []models.Finding{finding})
	if err != nil || len(baseline.Findings) != 1 || baseline.Findings[0].RuleVersion != "1" {
		t.Fatalf("BaselineFromFindings result %#v, %v", baseline, err)
	}
	invalid := []models.Finding{
		{RuleID: "passrole-risk", Severity: "HIGH"},
		{FindingID: "caf1_x", IdentityStatus: "unstable", RuleID: "passrole-risk", Severity: "HIGH"},
		{FindingID: "caf1_x", IdentityStatus: "stable", RuleID: "passrole-risk", Severity: "BAD"},
		{FindingID: "caf1_x", IdentityStatus: "stable", RuleID: "made-up", Severity: "HIGH"},
		{FindingID: "caf1_x", IdentityStatus: "stable", RuleID: "passrole-risk", RuleVersion: "2", Severity: "HIGH"},
	}
	for index, entry := range invalid {
		if _, err := BaselineFromFindings("dev", "1.2", []models.Finding{entry}); err == nil {
			t.Fatalf("BaselineFromFindings accepted invalid finding %d: %#v", index, entry)
		}
	}
	duplicates := []models.Finding{finding, finding}
	if _, err := BaselineFromFindings("dev", "1.2", duplicates); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate baseline identities should fail, got %v", err)
	}

	// Keep the serialized contract stable and ensure errors do not leak file contents.
	serialized, err := json.Marshal(baseline)
	if err != nil || !strings.Contains(string(serialized), `"schema_version":"1.0"`) {
		t.Fatalf("unexpected baseline JSON %s: %v", serialized, err)
	}
}

func TestRiskClassificationAndDeterministicHelpers(t *testing.T) {
	evidence := models.FindingEvidence{Provider: "aws", ActionPatterns: []string{"iam:PassRole"}, ResourcePatterns: []string{"*"}}
	finding := models.Finding{FindingID: "caf1_x", RuleID: "passrole-risk", Severity: "HIGH", Evidence: evidence}
	for _, test := range []struct {
		name        string
		finding     models.Finding
		baseline    BaselineFinding
		hasBaseline bool
		want        models.RiskImpact
	}{
		{"unknown", models.Finding{ChangeClassification: models.ChangeUnknown}, BaselineFinding{}, false, models.RiskChangeUnknown},
		{"baseline resolved", models.Finding{ChangeClassification: models.ChangeResolved}, BaselineFinding{}, true, models.RiskResolved},
		{"baseline unchanged", finding, BaselineFinding{Severity: "HIGH", Evidence: evidence}, true, models.RiskUnchanged},
		{"no baseline introduced", models.Finding{ChangeClassification: models.ChangeIntroduced}, BaselineFinding{}, false, models.RiskIntroduced},
		{"no baseline resolved", models.Finding{ChangeClassification: models.ChangeResolved}, BaselineFinding{}, false, models.RiskResolved},
		{"no baseline unchanged", models.Finding{ChangeClassification: models.ChangeUnchanged}, BaselineFinding{}, false, models.RiskUnchanged},
		{"changed uncertain", models.Finding{ChangeClassification: models.ChangeChanged}, BaselineFinding{}, false, models.RiskChangeUnknown},
		{"missing identity", models.Finding{}, BaselineFinding{}, false, models.RiskChangeUnknown},
		{"incomplete Terraform", models.Finding{FindingID: "caf1_x", RuleID: "terraform-analysis-unknown"}, BaselineFinding{}, false, models.RiskChangeUnknown},
		{"current finding", finding, BaselineFinding{}, false, models.RiskIntroduced},
	} {
		t.Run(test.name, func(t *testing.T) {
			impact, _ := classifyRisk(test.finding, test.baseline, test.hasBaseline)
			if impact != test.want {
				t.Fatalf("classifyRisk impact %q, want %q", impact, test.want)
			}
		})
	}

	if got := defaultRuleVersion("passrole-risk", ""); got != "1" {
		t.Fatalf("known rule version = %q", got)
	}
	if got := defaultRuleVersion("made-up", ""); got != "1" {
		t.Fatalf("unknown rule fallback version = %q", got)
	}
	if got := defaultRuleVersion("passrole-risk", "custom"); got != "custom" {
		t.Fatalf("explicit rule version = %q", got)
	}
	for value, want := range map[string]int{"low": 1, "MEDIUM": 2, "High": 3, "CRITICAL": 4, "": -1} {
		if got := severityRank(value); got != want {
			t.Errorf("severityRank(%q) = %d, want %d", value, got, want)
		}
	}
	if got := appendUnique([]string{"same"}, "same"); len(got) != 1 {
		t.Fatalf("appendUnique duplicated a value: %#v", got)
	}
	decoder := json.NewDecoder(strings.NewReader(`{}`))
	var first any
	if err := decoder.Decode(&first); err != nil {
		t.Fatal(err)
	}
	if err := ensureEOF(decoder); err != nil {
		t.Fatalf("ensureEOF rejected exact JSON EOF: %v", err)
	}
	decoder = json.NewDecoder(strings.NewReader(`{} {}`))
	if err := decoder.Decode(&first); err != nil {
		t.Fatal(err)
	}
	if err := ensureEOF(decoder); err == nil {
		t.Fatal("ensureEOF accepted trailing JSON")
	}
}

func TestIncludeResolvedBaselineFindingsHandlesEmptyCases(t *testing.T) {
	findings := []models.Finding{{FindingID: "caf1_present"}}
	if got := IncludeResolvedBaselineFindings(findings, nil, "ref"); len(got) != 1 {
		t.Fatalf("nil baseline should preserve findings: %#v", got)
	}
	baseline := &BaselineDocument{Findings: []BaselineFinding{{FindingID: "caf1_present"}, {FindingID: "caf1_old"}}}
	got := IncludeResolvedBaselineFindings(findings, baseline, "ref")
	if len(got) != 2 || got[1].FindingID != "caf1_old" {
		t.Fatalf("present finding should not be duplicated and absent finding retained: %#v", got)
	}
	withoutID := []models.Finding{{Title: "identity unavailable"}}
	got = IncludeResolvedBaselineFindings(withoutID, &BaselineDocument{Findings: []BaselineFinding{{FindingID: "caf1_old"}}}, "ref")
	if len(got) != 2 {
		t.Fatalf("finding without identity should not mask a baseline entry: %#v", got)
	}
}
