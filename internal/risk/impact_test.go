package risk

import (
	"testing"

	"cloudattack-community/internal/models"
)

func TestCompareNormalizedRiskChanges(t *testing.T) {
	tests := []struct {
		name          string
		before, after models.Finding
		want          models.RiskImpact
	}{
		{name: "new action outside previous wildcard", before: models.Finding{Severity: "HIGH", Evidence: models.FindingEvidence{ActionPatterns: []string{"iam:GetRole"}, ResourcePatterns: []string{"arn:aws:iam::123:role/app"}}}, after: models.Finding{Severity: "HIGH", Evidence: models.FindingEvidence{ActionPatterns: []string{"iam:GetRole", "iam:PassRole"}, ResourcePatterns: []string{"arn:aws:iam::123:role/app"}}}, want: models.RiskMateriallyWorsened},
		{name: "new action covered by old wildcard", before: models.Finding{Severity: "HIGH", Evidence: models.FindingEvidence{ActionPatterns: []string{"iam:*"}, ResourcePatterns: []string{"*"}}}, after: models.Finding{Severity: "HIGH", Evidence: models.FindingEvidence{ActionPatterns: []string{"iam:*", "iam:PassRole"}, ResourcePatterns: []string{"*"}}}, want: models.RiskContextOnly},
		{name: "condition changed is unknown", before: models.Finding{Severity: "HIGH", Evidence: models.FindingEvidence{ActionPatterns: []string{"iam:PassRole"}, ConditionPresent: true}}, after: models.Finding{Severity: "HIGH", Evidence: models.FindingEvidence{ActionPatterns: []string{"iam:PassRole"}}}, want: models.RiskChangeUnknown},
		{name: "missing facts are unknown", before: models.Finding{Severity: "HIGH"}, after: models.Finding{Severity: "HIGH"}, want: models.RiskChangeUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, _ := Compare(test.before, test.after)
			if got != test.want {
				t.Fatalf("Compare() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestCompareRiskRecognizesUnchangedAndUniversalScopeReduction(t *testing.T) {
	unchanged := models.Finding{Evidence: models.FindingEvidence{Provider: "aws", ActionPatterns: []string{"iam:PassRole"}, ResourcePatterns: []string{"*"}}}
	impact, _ := Compare(unchanged, unchanged)
	if impact != models.RiskUnchanged {
		t.Fatalf("identical supported security facts should be unchanged, got %s", impact)
	}
	narrowed := unchanged
	narrowed.Evidence.ResourcePatterns = []string{"arn:aws:iam::123456789012:role/deploy"}
	impact, _ = Compare(unchanged, narrowed)
	if impact != models.RiskReduced {
		t.Fatalf("narrowing a universal resource scope should be reduced, got %s", impact)
	}
}

func TestCompareRiskImpactClassificationMatrix(t *testing.T) {
	base := models.Finding{
		Severity: "HIGH",
		Evidence: models.FindingEvidence{
			Provider:            "aws",
			RoleReference:       "aws_iam_role.app",
			PrincipalReferences: []string{"arn:aws:iam::123456789012:role/app"},
			ActionPatterns:      []string{"iam:GetRole"},
			ResourcePatterns:    []string{"*"},
		},
	}
	tests := []struct {
		name   string
		before models.Finding
		after  models.Finding
		want   models.RiskImpact
	}{
		{name: "severity increase", before: base, after: func() models.Finding { f := base; f.Severity = "CRITICAL"; return f }(), want: models.RiskMateriallyWorsened},
		{name: "severity decrease", before: base, after: func() models.Finding { f := base; f.Severity = "MEDIUM"; return f }(), want: models.RiskReduced},
		{name: "principal scope expands", before: base, after: func() models.Finding {
			f := base
			f.Evidence.PrincipalReferences = append(f.Evidence.PrincipalReferences, "arn:aws:iam::123456789012:role/other")
			return f
		}(), want: models.RiskMateriallyWorsened},
		{name: "context reference changes", before: base, after: func() models.Finding { f := base; f.Evidence.RoleReference = "aws_iam_role.application"; return f }(), want: models.RiskContextOnly},
		{name: "provider facts are incompatible", before: base, after: func() models.Finding { f := base; f.Evidence.Provider = "gcp"; return f }(), want: models.RiskChangeUnknown},
		{name: "mixed expansion and reduction", before: base, after: func() models.Finding {
			f := base
			f.Evidence.ActionPatterns = []string{"iam:GetRole", "iam:PassRole"}
			f.Evidence.ResourcePatterns = []string{"arn:aws:iam::123456789012:role/app"}
			return f
		}(), want: models.RiskChangeUnknown},
		{name: "wildcard scope cannot be ordered", before: func() models.Finding { f := base; f.Evidence.ActionPatterns = []string{"iam:Put*"}; return f }(), after: func() models.Finding { f := base; f.Evidence.ActionPatterns = []string{"iam:PutRole"}; return f }(), want: models.RiskChangeUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, _ := Compare(test.before, test.after)
			if got != test.want {
				t.Fatalf("Compare() = %q, want %q", got, test.want)
			}
		})
	}
}
