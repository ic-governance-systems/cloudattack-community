package input

import (
	"encoding/json"
	"strings"
	"testing"

	"cloudattack-community/internal/models"
)

func TestTerraformStateBuilderResolvesAndDeduplicatesPolicyAttachments(t *testing.T) {
	builder := newTerraformStateBuilder("after")
	builder.roles = []models.Role{{Name: "app", Address: "aws_iam_role.app"}, {Name: "other", Address: "aws_iam_role.other"}}
	builder.roleByAddress = map[string]int{"aws_iam_role.app": 0, "aws_iam_role.other": 1}
	builder.rolesByName = map[string][]int{"app": {0}, "other": {1}}
	policy := models.Policy{Address: "aws_iam_policy.shared", StatementIndex: 0, Effect: "Allow", Actions: []string{"iam:PassRole"}}
	builder.managed["arn:aws:iam::111111111111:policy/shared"] = []models.Policy{policy}
	builder.attachments = []terraformAttachment{
		{address: "aws_iam_role_policy_attachment.app", role: "app", policyARN: "arn:aws:iam::111111111111:policy/shared"},
		{address: "aws_iam_role_policy_attachment.app_again", role: "aws_iam_role.app", policyARN: "arn:aws:iam::111111111111:policy/shared"},
		{address: "aws_iam_role_policy_attachment.other", roleList: []string{"other"}, policies: []models.Policy{policy}},
	}
	builder.resolve()
	if len(builder.roles[0].Policies) != 1 || len(builder.roles[0].Policies[0].AttachmentAddresses) != 2 {
		t.Fatalf("duplicate attachments should preserve one policy and both source addresses: %#v", builder.roles[0].Policies)
	}
	if len(builder.roles[1].Policies) != 1 || builder.roles[1].Policies[0].AttachmentAddresses[0] != "aws_iam_role_policy_attachment.other" {
		t.Fatalf("role-list attachment did not resolve: %#v", builder.roles[1].Policies)
	}
}

func TestTerraformStateBuilderReportsUnresolvedPolicyAndRoleReferences(t *testing.T) {
	builder := newTerraformStateBuilder("after")
	builder.roles = []models.Role{{Name: "duplicate"}, {Name: "duplicate"}}
	builder.rolesByName = map[string][]int{"duplicate": {0, 1}}
	builder.managed["arn:ambiguous"] = nil
	builder.attachments = []terraformAttachment{
		{address: "missing-policy", role: "duplicate", policyARN: "arn:missing"},
		{address: "ambiguous-policy", role: "duplicate", policyARN: "arn:ambiguous"},
		{address: "missing-role", role: "no-such-role", policies: []models.Policy{{Address: "inline"}}},
	}
	builder.resolve()
	if len(builder.uncertainties) != 3 {
		t.Fatalf("expected three explicit unresolved-reference findings, got %#v", builder.uncertainties)
	}
	joined := builder.uncertainties[0].Reason + "\n" + builder.uncertainties[1].Reason + "\n" + builder.uncertainties[2].Reason
	for _, marker := range []string{"not present", "ambiguous", "not present or is ambiguous"} {
		if !strings.Contains(joined, marker) {
			t.Errorf("unresolved reference reason %q not present in %q", marker, joined)
		}
	}
}

func TestTerraformStateBuilderAddTracksUnknownAccountAndDuplicateResources(t *testing.T) {
	builder := newTerraformStateBuilder("after")
	unknown := terraformResourceChange{Address: "unknown-name", Type: "aws_iam_role", AfterUnknown: map[string]json.RawMessage{"name": json.RawMessage(`true`)}}
	added, err := builder.add(unknown, 0)
	if err != nil || added || len(builder.uncertainties) != 1 || !strings.Contains(builder.uncertainties[0].Reason, "unknown") {
		t.Fatalf("unknown required role field was not safely retained: %v %v %#v", added, err, builder.uncertainties)
	}

	role := terraformResourceChange{
		Address: "aws_iam_role.external", Type: "aws_iam_role",
		After: map[string]json.RawMessage{
			"name":               json.RawMessage(`"external"`),
			"assume_role_policy": json.RawMessage(`{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"arn:aws:iam::999999999999:root"}}]}`),
		},
	}
	added, err = builder.add(role, 1)
	if err != nil || !added || len(builder.uncertainties) != 2 {
		t.Fatalf("missing role account context should be recorded without discarding role: %v %v %#v", added, err, builder.uncertainties)
	}
	added, err = builder.add(role, 2)
	if err == nil || added || !strings.Contains(err.Error(), "duplicated") {
		t.Fatalf("duplicate role resource should fail: %v %v", added, err)
	}

	added, err = builder.add(terraformResourceChange{Address: "aws_unsupported.x", Type: "aws_unsupported"}, 3)
	if err != nil || !added {
		t.Fatalf("unsupported but well-formed resources should remain outside the supported analysis: %v %v", added, err)
	}
}

func TestTerraformDataActionContractAndAccountExtraction(t *testing.T) {
	for _, test := range []struct {
		actions []string
		valid   bool
	}{
		{[]string{"no-op"}, true},
		{[]string{"create"}, true},
		{[]string{"read"}, true},
		{[]string{"update"}, true},
		{[]string{"delete"}, true},
		{[]string{"delete", "create"}, true},
		{[]string{"create", "delete"}, true},
		{[]string{"delete", "update"}, false},
		{nil, false},
	} {
		err := validateTerraformActionSet(test.actions)
		if (err == nil) != test.valid {
			t.Errorf("validateTerraformActionSet(%v) error=%v, valid=%v", test.actions, err, test.valid)
		}
	}
	for _, test := range []struct{ arn, want string }{
		{"arn:aws:iam::123456789012:role/app", "123456789012"},
		{"arn:aws:iam::123456789012", "123456789012"},
		{"arn:aws:sts::123456789012:assumed-role/app/session", ""},
		{"", ""},
	} {
		if got := extractAccountFromARN(test.arn); got != test.want {
			t.Errorf("extractAccountFromARN(%q)=%q, want %q", test.arn, got, test.want)
		}
	}
}
