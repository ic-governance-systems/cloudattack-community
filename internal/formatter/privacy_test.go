package formatter

import (
	"strings"
	"testing"

	"cloudattack-community/internal/models"
)

func TestRedactSensitiveValuesRetainsGateAndRuleContracts(t *testing.T) {
	report := models.Report{
		Findings: []models.Finding{{
			FindingID: "caf1_hash", RuleID: "passrole-risk", RuleVersion: "1", Severity: "CRITICAL", Title: "PassRole Risk Detected",
			Role: "builder-private", Issue: "principal arn:aws:iam::123456789012:role/private may pass",
			Impact: "private impact", ResourceAddress: "aws_iam_role_policy.private", RoleAddress: "aws_iam_role.private",
			Evidence:   models.FindingEvidence{Provider: "aws", RoleReference: "builder-private", PolicyReference: "aws_iam_role_policy.private", PrincipalReferences: []string{"arn:aws:iam::123456789012:role/private"}, ActionPatterns: []string{"iam:PassRole"}, ResourcePatterns: []string{"arn:aws:iam::123456789012:role/private"}},
			RiskImpact: models.RiskIntroduced, GateOutcome: "blocked",
		}},
		Provenance: &models.ScanProvenance{Repository: &models.RepositoryProvenance{Identifier: "private/repository"}},
	}
	RedactSensitiveValues(&report)
	output, err := ToJSON(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"builder-private", "123456789012", "private/repository", "aws_iam_role_policy.private", "arn:aws"} {
		if strings.Contains(output, secret) {
			t.Fatalf("redacted report leaked %q: %s", secret, output)
		}
	}
	for _, preserved := range []string{"passrole-risk", "caf1_hash", "CRITICAL", "introduced", "blocked", "sensitive_values_redacted"} {
		if !strings.Contains(output, preserved) {
			t.Fatalf("redacted report lost %q: %s", preserved, output)
		}
	}
}
