package rules

// Versions are stable public contracts. Bump a rule independently when its
// normalized semantics or identity behavior changes incompatibly.
var versions = map[string]string{
	"conditional-passrole-review":           "1",
	"external-account-trust":                "1",
	"external-aws-principal-trust":          "1",
	"overly-permissive-trust":               "1",
	"passrole-risk":                         "1",
	"potential-passrole-trust-relationship": "1",
	"terraform-analysis-unknown":            "1",
}

func Version(id string) (string, bool) {
	version, ok := versions[id]
	return version, ok
}
