package formatter

import (
	"encoding/json"
	"strings"

	"cloudattack-community/internal/models"
	"cloudattack-community/internal/version"
)

// JSONReport is the versioned public machine-readable scan contract.
type JSONReport struct {
	SchemaVersion string                       `json:"schema_version"`
	Tool          JSONTool                     `json:"tool"`
	Scan          JSONScan                     `json:"scan"`
	Provenance    *models.ScanProvenance       `json:"provenance,omitempty"`
	Summary       JSONSummary                  `json:"summary"`
	Findings      []JSONFinding                `json:"findings"`
	Analysis      models.AnalysisCompleteness  `json:"analysis"`
	Gate          models.GateEvaluation        `json:"gate"`
	Compatibility models.CompatibilityMetadata `json:"compatibility"`
	Privacy       JSONPrivacy                  `json:"privacy"`
}

type JSONPrivacy struct {
	SensitiveValuesRedacted bool `json:"sensitive_values_redacted"`
}

type JSONTool struct {
	Name    string `json:"name"`
	Edition string `json:"edition"`
	Version string `json:"version"`
}

type JSONScan struct {
	SourceType string `json:"source_type"`
}

type JSONSummary struct {
	Total    int `json:"total"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

type JSONFinding struct {
	ID                      string                  `json:"id"`
	Severity                string                  `json:"severity"`
	Title                   string                  `json:"title"`
	Role                    string                  `json:"role"`
	Issue                   string                  `json:"issue"`
	Impact                  string                  `json:"impact"`
	Path                    []string                `json:"path"`
	Limitations             []string                `json:"limitations,omitempty"`
	RuleID                  string                  `json:"rule_id,omitempty"`
	RuleVersion             string                  `json:"rule_version,omitempty"`
	ResourceAddress         string                  `json:"resource_address,omitempty"`
	RoleAddress             string                  `json:"role_address,omitempty"`
	RelatedAddresses        []string                `json:"related_addresses,omitempty"`
	StatementIndex          *int                    `json:"statement_index,omitempty"`
	ChangeClassification    string                  `json:"change_classification,omitempty"`
	ChangeSummary           string                  `json:"change_summary,omitempty"`
	ChangeID                string                  `json:"change_id,omitempty"`
	RiskImpact              string                  `json:"risk_impact,omitempty"`
	RiskImpactSummary       string                  `json:"risk_impact_summary,omitempty"`
	GateOutcome             string                  `json:"gate_outcome,omitempty"`
	BaselineReference       string                  `json:"baseline_reference,omitempty"`
	ExceptionReference      string                  `json:"exception_reference,omitempty"`
	FindingID               string                  `json:"finding_id,omitempty"`
	IdentityStatus          string                  `json:"identity_status,omitempty"`
	PreviousResourceAddress string                  `json:"previous_resource_address,omitempty"`
	Remediation             string                  `json:"remediation,omitempty"`
	Evidence                *models.FindingEvidence `json:"evidence,omitempty"`
}

// ToJSON converts internal findings into the stable public JSON contract.
func ToJSON(report models.Report) (string, error) {
	sourceType := report.SourceType
	if sourceType == "" {
		sourceType = "aws-iam-json"
	}
	output := JSONReport{
		SchemaVersion: "1.2",
		Tool: JSONTool{
			Name:    "cloudattack",
			Edition: "community",
			Version: version.Current,
		},
		Scan:          JSONScan{SourceType: sourceType},
		Provenance:    report.Provenance,
		Analysis:      report.Analysis,
		Gate:          report.Gate,
		Compatibility: report.Compatibility,
		Privacy:       JSONPrivacy{SensitiveValuesRedacted: report.SensitiveValuesRedacted},
		Summary:       JSONSummary{},
		Findings:      make([]JSONFinding, 0, len(report.Findings)),
	}

	for _, finding := range report.Findings {
		output.Summary.Total++
		switch strings.ToUpper(finding.Severity) {
		case "CRITICAL":
			output.Summary.Critical++
		case "HIGH":
			output.Summary.High++
		case "MEDIUM":
			output.Summary.Medium++
		case "LOW":
			output.Summary.Low++
		}

		path := finding.Path
		if path == nil {
			path = []string{}
		}
		ruleID := finding.RuleID
		if ruleID == "" {
			ruleID = stableFindingID(finding.Title)
		}
		output.Findings = append(output.Findings, JSONFinding{
			ID:                      ruleID, // Retained as the legacy rule-ID field.
			Severity:                finding.Severity,
			Title:                   finding.Title,
			Role:                    finding.Role,
			Issue:                   finding.Issue,
			Impact:                  finding.Impact,
			Path:                    path,
			Limitations:             finding.Limitations,
			RuleID:                  finding.RuleID,
			RuleVersion:             finding.RuleVersion,
			ResourceAddress:         finding.ResourceAddress,
			RoleAddress:             finding.RoleAddress,
			RelatedAddresses:        finding.RelatedAddresses,
			StatementIndex:          finding.StatementIndex,
			ChangeClassification:    string(finding.ChangeClassification),
			ChangeSummary:           finding.ChangeSummary,
			ChangeID:                finding.ChangeID,
			RiskImpact:              string(finding.RiskImpact),
			RiskImpactSummary:       finding.RiskImpactSummary,
			GateOutcome:             finding.GateOutcome,
			BaselineReference:       finding.BaselineReference,
			ExceptionReference:      finding.ExceptionReference,
			FindingID:               finding.FindingID,
			IdentityStatus:          finding.IdentityStatus,
			PreviousResourceAddress: finding.PreviousResourceAddress,
			Remediation:             finding.Remediation,
			Evidence:                findingEvidencePtr(finding.Evidence),
		})
	}

	data, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func stableFindingID(title string) string {
	switch title {
	case "PassRole Risk Detected":
		return "passrole-risk"
	case "Conditional PassRole Permission Requires Review":
		return "conditional-passrole-review"
	case "External Account Trust Relationship":
		return "external-account-trust"
	case "Overly Permissive Trust Policy":
		return "overly-permissive-trust"
	case "Privilege Escalation Path Detected":
		return "simple-privilege-escalation"
	case "Potential PassRole Trust Relationship":
		return "potential-passrole-trust-relationship"
	case "External AWS Principal Trust Relationship":
		return "external-aws-principal-trust"
	case "Suspicious Trust Relationship":
		return "suspicious-trust-relationship"
	default:
		return slugify(title)
	}
}

func slugify(value string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(value) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if b.Len() > 0 {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}
