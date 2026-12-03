package detector

import (
	"testing"

	"cloudattack-community/internal/models"
)

func TestRunTerraformAnalysisIntroducedResolvedUnchangedAndReduced(t *testing.T) {
	role := terraformTestRole("worker", "aws_iam_role.worker", "aws_iam_role_policy.worker", "*")
	narrowed := terraformTestRole("worker", "aws_iam_role.worker", "aws_iam_role_policy.worker", "arn:aws:iam::111111111111:role/target")
	changes := terraformTestChanges("aws_iam_role.worker", "aws_iam_role_policy.worker")
	tests := []struct {
		name       string
		plan       models.TerraformPlan
		wantChange models.ChangeClassification
		wantRisk   models.RiskImpact
	}{
		{"introduced", models.TerraformPlan{AfterRoles: []models.Role{role}, Changes: changes}, models.ChangeIntroduced, models.RiskIntroduced},
		{"resolved", models.TerraformPlan{BeforeRoles: []models.Role{role}, Changes: changes}, models.ChangeResolved, models.RiskResolved},
		{"unchanged", models.TerraformPlan{BeforeRoles: []models.Role{role}, AfterRoles: []models.Role{role}, Changes: changes}, models.ChangeUnchanged, models.RiskUnchanged},
		{"narrowed resource scope", models.TerraformPlan{BeforeRoles: []models.Role{role}, AfterRoles: []models.Role{narrowed}, Changes: changes}, models.ChangeChanged, models.RiskReduced},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			findings := RunTerraformAnalysis(test.plan)
			if len(findings) != 1 || findings[0].ChangeClassification != test.wantChange || findings[0].RiskImpact != test.wantRisk {
				t.Fatalf("unexpected Terraform risk classification: %#v", findings)
			}
		})
	}
}

func TestRunTerraformAnalysisDoesNotGuessIncompleteOrAmbiguousChanges(t *testing.T) {
	role := terraformTestRole("worker", "aws_iam_role.worker", "aws_iam_role_policy.worker", "arn:aws:iam::111111111111:role/target")
	incomplete := terraformTestChanges("aws_iam_role.worker", "aws_iam_role_policy.worker")
	incomplete[0].BeforeKnown = false
	findings := RunTerraformAnalysis(models.TerraformPlan{AfterRoles: []models.Role{role}, Changes: incomplete})
	if len(findings) != 1 || findings[0].ChangeClassification != models.ChangeUnknown || findings[0].RiskImpact != models.RiskChangeUnknown {
		t.Fatalf("incomplete before-state was treated as an introduction: %#v", findings)
	}

	before := terraformTestRole("worker", "aws_iam_role.worker", "aws_iam_role_policy.worker", "arn:aws:iam::111111111111:role/old-a", "arn:aws:iam::111111111111:role/old-b")
	after := terraformTestRole("worker", "aws_iam_role.worker", "aws_iam_role_policy.worker", "arn:aws:iam::111111111111:role/new-a", "arn:aws:iam::111111111111:role/new-b")
	findings = RunTerraformAnalysis(models.TerraformPlan{BeforeRoles: []models.Role{before}, AfterRoles: []models.Role{after}, Changes: terraformTestChanges("aws_iam_role.worker", "aws_iam_role_policy.worker")})
	if len(findings) != 4 {
		t.Fatalf("ambiguous multi-finding resource change lost history: %#v", findings)
	}
	for _, finding := range findings {
		if finding.ChangeClassification != models.ChangeUnknown || finding.RiskImpact != models.RiskChangeUnknown {
			t.Fatalf("ambiguous finding was classified as introduced or resolved: %#v", finding)
		}
	}
}

func TestRunTerraformAnalysisPairsMovedResourcesAndRecordsUncertainty(t *testing.T) {
	before := terraformTestRole("worker", "aws_iam_role.worker", "aws_iam_role_policy.worker", "arn:aws:iam::111111111111:role/target")
	after := terraformTestRole("worker", "aws_iam_role.worker_new", "aws_iam_role_policy.worker_new", "arn:aws:iam::111111111111:role/target")
	changes := []models.TerraformResourceChange{
		{Address: "aws_iam_role.worker_new", PreviousAddress: "aws_iam_role.worker", BeforeKnown: true, AfterKnown: true, BeforePresent: true, AfterPresent: true},
		{Address: "aws_iam_role_policy.worker_new", PreviousAddress: "aws_iam_role_policy.worker", BeforeKnown: true, AfterKnown: true, BeforePresent: true, AfterPresent: true},
	}
	findings := RunTerraformAnalysis(models.TerraformPlan{BeforeRoles: []models.Role{before}, AfterRoles: []models.Role{after}, Changes: changes})
	if len(findings) != 1 || findings[0].ChangeClassification != models.ChangeUnchanged || findings[0].PreviousResourceAddress != "aws_iam_role_policy.worker" {
		t.Fatalf("unique moved resource did not preserve identity and history: %#v", findings)
	}

	plan := models.TerraformPlan{Uncertainties: []models.TerraformUncertainty{{Address: "aws_iam_role.unknown", Side: "after", Reason: "unknown policy value"}}}
	findings = RunTerraformAnalysis(plan)
	if len(findings) != 1 || findings[0].RuleID != "terraform-analysis-unknown" || findings[0].ChangeClassification != models.ChangeUnknown {
		t.Fatalf("resource uncertainty was not surfaced as an explicit finding: %#v", findings)
	}
}

func TestTerraformComparisonHelpersAreConservative(t *testing.T) {
	finding := models.Finding{RuleID: "passrole-risk", RoleAddress: "aws_iam_role.worker", ResourceAddress: "aws_iam_role_policy.worker", RelatedAddresses: []string{"aws_iam_role_policy.worker"}}
	if completeFor(finding, "before", models.TerraformPlan{}) {
		t.Fatal("missing resource metadata should not establish completeness")
	}
	plan := models.TerraformPlan{Changes: []models.TerraformResourceChange{
		{Address: "aws_iam_role.worker", PreviousAddress: "aws_iam_role.old", BeforeKnown: true, AfterKnown: true},
		{Address: "aws_iam_role_policy.worker", BeforeKnown: true, AfterKnown: false},
	}}
	if completeFor(finding, "after", plan) {
		t.Fatal("unknown state on any correlated resource should be incomplete")
	}
	if got := canonicalAddress("aws_iam_role.worker", "after", plan); got != "aws_iam_role.old" {
		t.Fatalf("canonical previous address = %q", got)
	}
	if severityOrder("critical") != 0 || severityOrder("high") != 1 || severityOrder("medium") != 2 || severityOrder("low") != 3 || severityOrder("other") != 4 {
		t.Fatal("Terraform severity ordering changed")
	}
	if indexed := indexFindings([]models.Finding{{FindingID: "caf1_x"}}, func(f models.Finding) string { return f.FindingID }); len(indexed) != 1 {
		t.Fatal("finding index omitted a non-empty key")
	}
}

func terraformTestRole(name, roleAddress, policyAddress string, resources ...string) models.Role {
	return models.Role{
		Name: name, AccountID: "111111111111", Address: roleAddress,
		Policies: []models.Policy{{Effect: "Allow", Actions: []string{"iam:PassRole"}, Resources: resources, Address: policyAddress}},
	}
}

func terraformTestChanges(addresses ...string) []models.TerraformResourceChange {
	changes := make([]models.TerraformResourceChange, 0, len(addresses))
	for _, address := range addresses {
		changes = append(changes, models.TerraformResourceChange{Address: address, BeforeKnown: true, AfterKnown: true, BeforePresent: true, AfterPresent: true})
	}
	return changes
}
