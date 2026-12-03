package models

type ChangeClassification string

const (
	ChangeIntroduced ChangeClassification = "introduced"
	ChangeChanged    ChangeClassification = "changed"
	ChangeResolved   ChangeClassification = "resolved"
	ChangeUnchanged  ChangeClassification = "unchanged"
	ChangeUnknown    ChangeClassification = "unknown"
)

// RiskImpact is independent from Terraform's change classification. A changed
// finding may be context-only or incomparable and must not be treated as a
// material increase without supporting normalized security facts.
type RiskImpact string

const (
	RiskIntroduced         RiskImpact = "introduced"
	RiskMateriallyWorsened RiskImpact = "materially_worsened"
	RiskReduced            RiskImpact = "reduced"
	RiskUnchanged          RiskImpact = "unchanged"
	RiskContextOnly        RiskImpact = "context_only"
	RiskResolved           RiskImpact = "resolved"
	RiskChangeUnknown      RiskImpact = "unknown"
)

type Finding struct {
	RuleID                  string               `json:"rule_id,omitempty"`
	RuleVersion             string               `json:"rule_version,omitempty"`
	FindingID               string               `json:"finding_id,omitempty"`
	ChangeID                string               `json:"change_id,omitempty"`
	IdentityStatus          string               `json:"identity_status,omitempty"`
	Title                   string               `json:"title"`
	Severity                string               `json:"severity"`
	Role                    string               `json:"role"`
	Issue                   string               `json:"issue"`
	Impact                  string               `json:"impact"`
	Path                    []string             `json:"path,omitempty"`
	Limitations             []string             `json:"limitations,omitempty"`
	ResourceAddress         string               `json:"resource_address,omitempty"`
	PreviousResourceAddress string               `json:"previous_resource_address,omitempty"`
	RoleAddress             string               `json:"role_address,omitempty"`
	RelatedAddresses        []string             `json:"related_addresses,omitempty"`
	StatementIndex          *int                 `json:"statement_index,omitempty"`
	ChangeClassification    ChangeClassification `json:"change_classification,omitempty"`
	ChangeSummary           string               `json:"change_summary,omitempty"`
	RiskImpact              RiskImpact           `json:"risk_impact,omitempty"`
	RiskImpactSummary       string               `json:"risk_impact_summary,omitempty"`
	GateOutcome             string               `json:"gate_outcome,omitempty"`
	BaselineReference       string               `json:"baseline_reference,omitempty"`
	ExceptionReference      string               `json:"exception_reference,omitempty"`
	Remediation             string               `json:"remediation,omitempty"`
	Evidence                FindingEvidence      `json:"evidence,omitempty"`
	MatchKey                string               `json:"-"`
	ContextFingerprint      string               `json:"-"`
	ChangeUncertain         bool                 `json:"-"`
	IdentityRole            string               `json:"-"`
	IdentitySubject         string               `json:"-"`
	IdentityPolicy          string               `json:"-"`
}

// FindingEvidence contains bounded IAM facts used to explain a detected
// pattern. It deliberately omits full policy documents and condition bodies.
type FindingEvidence struct {
	Provider            string   `json:"provider,omitempty"`
	RoleReference       string   `json:"role_reference,omitempty"`
	PolicyReference     string   `json:"policy_reference,omitempty"`
	PrincipalReferences []string `json:"principal_references,omitempty"`
	ActionPatterns      []string `json:"action_patterns,omitempty"`
	ResourcePatterns    []string `json:"resource_patterns,omitempty"`
	ConditionPresent    bool     `json:"condition_present,omitempty"`
}
