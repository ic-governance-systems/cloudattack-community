package formatter

import (
	"strings"
	"testing"

	"cloudattack-community/internal/models"
)

func TestRenderDispatchesSupportedFormatsAndRejectsUnknown(t *testing.T) {
	report := models.Report{Summary: "0 issues found", Findings: []models.Finding{}, SourceType: "aws-iam-json"}
	for _, format := range []string{"text", "json", "sarif", "JSON", "SARIF"} {
		if output, err := Render(report, format); err != nil || output == "" {
			t.Errorf("Render(%q) returned %q, %v", format, output, err)
		}
	}
	if _, err := Render(report, "xml"); err == nil {
		t.Fatal("unsupported report format should fail")
	}
}

func TestTextReportIncludesExplicitEvaluationContext(t *testing.T) {
	index := 3
	report := models.Report{
		Summary: "1 issues found", Analysis: models.AnalysisCompleteness{Status: "complete"},
		Gate:       models.GateEvaluation{Mode: "all", Decision: "blocked", MinimumSeverity: "HIGH"},
		Provenance: &models.ScanProvenance{ScanID: "fixture-scan", TimestampUTC: "2026-12-02T12:00:00Z"},
		Findings: []models.Finding{{
			RuleID: "passrole-risk", FindingID: "caf1_fixture", IdentityStatus: "stable", Severity: "CRITICAL", Title: "PassRole Risk Detected",
			ChangeClassification: models.ChangeIntroduced, ChangeSummary: "Risk introduced.", ResourceAddress: "aws_iam_role_policy.worker",
			RiskImpact: models.RiskIntroduced, RiskImpactSummary: "Risk is present.", GateOutcome: "blocked", Role: "worker",
			Issue: "Broad PassRole permission.", Impact: "A role can be passed.", Limitations: []string{"Conditions are not evaluated."},
			Remediation: "Narrow the permission.", Path: []string{"worker", "target"}, StatementIndex: &index,
		}},
	}
	output := ToText(report)
	for _, expected := range []string{
		"Scan ID: fixture-scan", "Scanned at (UTC): 2026-12-02T12:00:00Z", "Rule ID: passrole-risk",
		"Finding ID: caf1_fixture", "Identity status: stable", "Change: introduced", "Risk impact: introduced",
		"Gate outcome: blocked", "Terraform resource: aws_iam_role_policy.worker", "Limitations:",
		"Remediation:", "worker → target", "Gate: blocked (all, minimum HIGH)", "Analysis completeness: complete",
	} {
		if !strings.Contains(output, expected) {
			t.Errorf("text report omitted %q:\n%s", expected, output)
		}
	}
}

func TestJSONUsesStableSlugForUnknownLegacyRuleTitle(t *testing.T) {
	output, err := ToJSON(models.Report{Findings: []models.Finding{{Title: "New Provider Rule", Severity: "NOTICE"}}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, `"id": "new-provider-rule"`) || !strings.Contains(output, `"total": 1`) {
		t.Fatalf("legacy JSON rule ID fallback was not deterministic: %s", output)
	}
	for _, title := range []string{
		"PassRole Risk Detected", "Conditional PassRole Permission Requires Review", "External Account Trust Relationship",
		"Overly Permissive Trust Policy", "Privilege Escalation Path Detected", "Potential PassRole Trust Relationship",
		"External AWS Principal Trust Relationship", "Suspicious Trust Relationship",
	} {
		if stableFindingID(title) == "" {
			t.Errorf("stable rule mapping is empty for %q", title)
		}
	}
}
