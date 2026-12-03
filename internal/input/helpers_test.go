package input

import (
	"encoding/json"
	"testing"

	"cloudattack-community/internal/models"
)

func TestInputSourceDispatchAndUnsupportedSource(t *testing.T) {
	iam, err := Parse(SourceIAM, []byte(`{"RoleDetailList":[]}`))
	if err != nil || len(iam) != 0 {
		t.Fatalf("IAM source dispatch returned %#v, %v", iam, err)
	}
	plan, err := ParseSource(SourceTerraformPlan, []byte(`{"format_version":"1.2","resource_changes":[]}`))
	if err != nil || len(plan) != 0 {
		t.Fatalf("Terraform source dispatch returned %#v, %v", plan, err)
	}
	if _, err := Parse("unsupported", []byte(`{}`)); err == nil {
		t.Fatal("unsupported source was accepted")
	}
	if _, err := ParseSource("unsupported", []byte(`{}`)); err == nil {
		t.Fatal("unsupported source wrapper was accepted")
	}
}

func TestTerraformMetadataAndReferenceHelpers(t *testing.T) {
	for _, test := range []struct {
		value string
		want  string
		ok    bool
	}{
		{"111111111111", "111111111111", true},
		{"arn:aws:iam::123456789012:root", "123456789012", true},
		{"arn:aws:iam::123456789012:role/app", "123456789012", true},
		{"arn:aws:sts::123456789012:assumed-role/app/session", "", false},
		{"12345678901x", "", false},
	} {
		got, ok := detectorAccount(test.value)
		if got != test.want || ok != test.ok {
			t.Errorf("detectorAccount(%q) = %q, %v", test.value, got, ok)
		}
	}
	for _, test := range []struct {
		value string
		want  bool
	}{
		{"000000000000", true},
		{"12345678901", false},
		{"12345678901x", false},
	} {
		if got := validAWSAccountID(test.value); got != test.want {
			t.Errorf("validAWSAccountID(%q) = %v, want %v", test.value, got, test.want)
		}
	}

	builder := newTerraformStateBuilder("after")
	builder.roleByAddress["aws_iam_role.app"] = 0
	builder.rolesByName["app"] = []int{0}
	for _, ref := range []string{"app", "aws_iam_role.app", "arn:aws:iam::123456789012:role/path/app"} {
		if index, ok := builder.resolveRole(ref); !ok || index != 0 {
			t.Errorf("resolveRole(%q) = %d, %v", ref, index, ok)
		}
	}
	if _, ok := builder.resolveRole("missing"); ok {
		t.Fatal("unknown role reference unexpectedly resolved")
	}
}

func TestTerraformActionUnknownAndStateHelpers(t *testing.T) {
	for _, test := range []struct {
		actions []string
		want    bool
	}{
		{nil, false},
		{[]string{"delete"}, true},
		{[]string{"delete", "delete"}, true},
		{[]string{"delete", "create"}, false},
	} {
		if got := isDeleteOnly(test.actions); got != test.want {
			t.Errorf("isDeleteOnly(%v) = %v, want %v", test.actions, got, test.want)
		}
	}
	if effectiveTerraformMode("") != "managed" || effectiveTerraformMode("data") != "data" {
		t.Fatal("Terraform mode normalization changed")
	}
	if !containsAction([]string{"delete", "create"}, "create") || containsAction([]string{"delete"}, "create") {
		t.Fatal("Terraform action membership check is incorrect")
	}
	if !isUnknown(map[string]json.RawMessage{"policy": json.RawMessage(`{"rules":[false,{"nested":true}]}`)}, "policy") {
		t.Fatal("nested true unknown marker was not detected")
	}
	if isUnknown(map[string]json.RawMessage{"policy": json.RawMessage(`{"rules":[false]}`)}, "policy") || isUnknown(map[string]json.RawMessage{"policy": json.RawMessage(`{bad`)}, "policy") || isUnknown(nil, "policy") {
		t.Fatal("false, malformed, and absent unknown markers must remain false")
	}
	if !containsUnknownValue(json.RawMessage(`true`)) || containsUnknownValue(json.RawMessage(`false`)) || containsUnknownValue(json.RawMessage(`null`)) {
		t.Fatal("unknown detector should recognize true markers and ignore false/null values")
	}
	if got := appendUnique([]string{"existing"}, "existing", "", "new"); len(got) != 2 || got[1] != "new" {
		t.Fatalf("appendUnique did not filter duplicates/empty values: %#v", got)
	}
	for kind, want := range map[string]int{"aws_iam_role": 2, "aws_iam_role_policy": 2, "aws_iam_policy": 1, "aws_iam_role_policy_attachment": 2, "aws_iam_policy_attachment": 2, "unknown": 0} {
		if got := len(requiredStateFields(kind)); got != want {
			t.Errorf("requiredStateFields(%q) has %d entries, want %d", kind, got, want)
		}
	}
}

func TestTerraformTrustAccountReferenceDetection(t *testing.T) {
	if trustNeedsRoleAccount([]models.Policy{{Principals: []models.Principal{{Type: "Service", Values: []string{"lambda.amazonaws.com"}}}}}) {
		t.Fatal("service principal should not require role account context")
	}
	if !trustNeedsRoleAccount([]models.Policy{{Principals: []models.Principal{{Type: "AWS", Values: []string{"arn:aws:iam::123456789012:root"}}}}}) {
		t.Fatal("AWS principal should require role account context")
	}
}

func TestTerraformInlinePolicyResolvesRoleARNWithPath(t *testing.T) {
	data := []byte(`{"format_version":"1.2","resource_changes":[
{"address":"aws_iam_role.app","type":"aws_iam_role","change":{"actions":["create"],"after":{"name":"app","arn":"arn:aws:iam::111111111111:role/team/app","assume_role_policy":"{\"Statement\":[]}"},"after_unknown":{}}},
{"address":"aws_iam_role_policy.app","type":"aws_iam_role_policy","change":{"actions":["create"],"after":{"role":"arn:aws:iam::111111111111:role/team/app","policy":"{\"Statement\":[]}"},"after_unknown":{}}}
]}`)
	plan, err := ParseTerraformPlan(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.AfterRoles) != 1 || len(plan.Uncertainties) != 0 {
		t.Fatalf("role ARN with path did not resolve to the Terraform role: %#v", plan)
	}
}
