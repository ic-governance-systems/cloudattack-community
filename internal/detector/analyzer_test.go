package detector

import (
	"testing"

	"cloudattack-community/internal/models"
)

func TestRunAnalysisDeduplicatesChainsAndSortsBySeverity(t *testing.T) {
	source := models.Role{
		Name: "source", AccountID: "111111111111", Address: "aws_iam_role.source",
		Policies: []models.Policy{{Effect: "Allow", Actions: []string{"iam:PassRole"}, Resources: []string{"arn:aws:iam::111111111111:role/target"}, Address: "aws_iam_role_policy.source"}},
	}
	target := models.Role{
		Name: "target", AccountID: "111111111111", Address: "aws_iam_role.target",
		Trust: []models.Policy{{Effect: "Allow", Principals: []models.Principal{{Type: "AWS", Values: []string{"arn:aws:iam::111111111111:root"}}}}},
	}
	external := models.Role{
		Name: "external", AccountID: "111111111111", Address: "aws_iam_role.external",
		Trust: []models.Policy{{Effect: "Allow", Principals: []models.Principal{{Type: "AWS", Values: []string{"arn:aws:iam::999999999999:root"}}}}},
	}

	findings := RunAnalysis([]models.Role{external, target, source, external})
	if len(findings) != 2 {
		t.Fatalf("expected one chain and one deduplicated external trust finding, got %#v", findings)
	}
	if findings[0].Title != "Potential PassRole Trust Relationship" || findings[0].Severity != "CRITICAL" || findings[1].Title != "External Account Trust Relationship" || findings[1].Severity != "HIGH" {
		t.Fatalf("findings were not sorted by risk severity: %#v", findings)
	}
	for _, finding := range findings {
		if finding.Title == "PassRole Risk Detected" {
			t.Fatal("redundant direct PassRole finding was not suppressed by the chain")
		}
	}
}

func TestRunAnalysisEmptyInput(t *testing.T) {
	if findings := RunAnalysis(nil); len(findings) != 0 {
		t.Fatalf("empty input produced findings: %#v", findings)
	}
}
