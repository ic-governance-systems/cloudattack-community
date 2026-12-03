package formatter

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"cloudattack-community/internal/models"
	"cloudattack-community/internal/version"
)

const sarifSchemaURI = "https://json.schemastore.org/sarif-2.1.0-rtm.5.json"

// SARIFReport is the public SARIF 2.1.0 output contract.
type SARIFReport struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

type SARIFRun struct {
	Tool       SARIFTool           `json:"tool"`
	Results    []SARIFResult       `json:"results"`
	Properties *SARIFRunProperties `json:"properties,omitempty"`
}

type SARIFRunProperties struct {
	CloudAttackProvenance              *models.ScanProvenance        `json:"cloudattackProvenance,omitempty"`
	CloudAttackAnalysis                *models.AnalysisCompleteness  `json:"cloudattackAnalysis,omitempty"`
	CloudAttackGate                    *models.GateEvaluation        `json:"cloudattackGate,omitempty"`
	CloudAttackCompatibility           *models.CompatibilityMetadata `json:"cloudattackCompatibility,omitempty"`
	CloudAttackSensitiveValuesRedacted bool                          `json:"cloudattackSensitiveValuesRedacted,omitempty"`
}

type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

type SARIFDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []SARIFRule `json:"rules"`
}

type SARIFRule struct {
	ID                   string                 `json:"id"`
	Name                 string                 `json:"name"`
	ShortDescription     SARIFMessage           `json:"shortDescription"`
	DefaultConfiguration SARIFRuleConfiguration `json:"defaultConfiguration"`
	Properties           map[string]string      `json:"properties,omitempty"`
}

type SARIFRuleConfiguration struct {
	Level string `json:"level"`
}

type SARIFResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             SARIFMessage      `json:"message"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          SARIFProperties   `json:"properties"`
}

type SARIFMessage struct {
	Text string `json:"text"`
}

type SARIFProperties struct {
	CloudAttackSeverity                string                  `json:"cloudattackSeverity"`
	CloudAttackPath                    []string                `json:"cloudattackPath,omitempty"`
	CloudAttackLimitations             []string                `json:"cloudattackLimitations,omitempty"`
	CloudAttackResourceAddress         string                  `json:"cloudattackResourceAddress,omitempty"`
	CloudAttackRoleAddress             string                  `json:"cloudattackRoleAddress,omitempty"`
	CloudAttackRelatedAddresses        []string                `json:"cloudattackRelatedAddresses,omitempty"`
	CloudAttackStatementIndex          *int                    `json:"cloudattackStatementIndex,omitempty"`
	CloudAttackChangeClassification    string                  `json:"cloudattackChangeClassification,omitempty"`
	CloudAttackChangeSummary           string                  `json:"cloudattackChangeSummary,omitempty"`
	CloudAttackFindingID               string                  `json:"cloudattackFindingId,omitempty"`
	CloudAttackIdentityStatus          string                  `json:"cloudattackIdentityStatus,omitempty"`
	CloudAttackPreviousResourceAddress string                  `json:"cloudattackPreviousResourceAddress,omitempty"`
	CloudAttackRemediation             string                  `json:"cloudattackRemediation,omitempty"`
	CloudAttackEvidence                *models.FindingEvidence `json:"cloudattackEvidence,omitempty"`
	CloudAttackRuleVersion             string                  `json:"cloudattackRuleVersion,omitempty"`
	CloudAttackChangeID                string                  `json:"cloudattackChangeId,omitempty"`
	CloudAttackRiskImpact              string                  `json:"cloudattackRiskImpact,omitempty"`
	CloudAttackRiskImpactSummary       string                  `json:"cloudattackRiskImpactSummary,omitempty"`
	CloudAttackGateOutcome             string                  `json:"cloudattackGateOutcome,omitempty"`
	CloudAttackBaselineReference       string                  `json:"cloudattackBaselineReference,omitempty"`
	CloudAttackExceptionReference      string                  `json:"cloudattackExceptionReference,omitempty"`
}

// ToSARIF converts internal findings into a deterministic SARIF 2.1.0 report.
func ToSARIF(report models.Report) (string, error) {
	run := SARIFRun{
		Tool: SARIFTool{Driver: SARIFDriver{
			Name:           "CloudAttack",
			Version:        version.Current,
			InformationURI: "https://github.com/ic-governance-systems/cloudattack-community",
			Rules:          make([]SARIFRule, 0),
		}},
		Results: make([]SARIFResult, 0, len(report.Findings)),
	}

	rulesByID := make(map[string]SARIFRule)
	for _, finding := range report.Findings {
		ruleID := finding.RuleID
		if ruleID == "" {
			ruleID = stableFindingID(finding.Title)
		}
		if _, exists := rulesByID[ruleID]; !exists {
			rulesByID[ruleID] = SARIFRule{
				ID:               ruleID,
				Name:             finding.Title,
				ShortDescription: SARIFMessage{Text: finding.Title},
				DefaultConfiguration: SARIFRuleConfiguration{
					Level: sarifLevel(finding.Severity),
				},
				Properties: map[string]string{"cloudattackRuleVersion": finding.RuleVersion},
			}
		}

		properties := SARIFProperties{CloudAttackSeverity: finding.Severity}
		if len(finding.Path) > 0 {
			properties.CloudAttackPath = append([]string{}, finding.Path...)
		}
		if len(finding.Limitations) > 0 {
			properties.CloudAttackLimitations = append([]string{}, finding.Limitations...)
		}
		properties.CloudAttackResourceAddress = finding.ResourceAddress
		properties.CloudAttackRoleAddress = finding.RoleAddress
		properties.CloudAttackRelatedAddresses = append([]string{}, finding.RelatedAddresses...)
		properties.CloudAttackStatementIndex = finding.StatementIndex
		properties.CloudAttackChangeClassification = string(finding.ChangeClassification)
		properties.CloudAttackChangeSummary = finding.ChangeSummary
		properties.CloudAttackFindingID = finding.FindingID
		properties.CloudAttackIdentityStatus = finding.IdentityStatus
		properties.CloudAttackPreviousResourceAddress = finding.PreviousResourceAddress
		properties.CloudAttackRemediation = finding.Remediation
		properties.CloudAttackEvidence = findingEvidencePtr(finding.Evidence)
		properties.CloudAttackRuleVersion = finding.RuleVersion
		properties.CloudAttackChangeID = finding.ChangeID
		properties.CloudAttackRiskImpact = string(finding.RiskImpact)
		properties.CloudAttackRiskImpactSummary = finding.RiskImpactSummary
		properties.CloudAttackGateOutcome = finding.GateOutcome
		properties.CloudAttackBaselineReference = finding.BaselineReference
		properties.CloudAttackExceptionReference = finding.ExceptionReference
		result := SARIFResult{
			RuleID: ruleID,
			Level:  sarifLevel(finding.Severity),
			Message: SARIFMessage{Text: fmt.Sprintf(
				"%s: %s Impact: %s Role: %s",
				finding.Title, finding.Issue, finding.Impact, finding.Role,
			)},
			Properties: properties,
		}
		if finding.FindingID != "" && finding.IdentityStatus == "stable" {
			result.PartialFingerprints = map[string]string{"cloudattack/finding-v1": finding.FindingID}
		}
		run.Results = append(run.Results, result)
	}
	if report.Provenance != nil {
		run.Properties = &SARIFRunProperties{CloudAttackProvenance: report.Provenance, CloudAttackAnalysis: &report.Analysis, CloudAttackGate: &report.Gate, CloudAttackCompatibility: &report.Compatibility, CloudAttackSensitiveValuesRedacted: report.SensitiveValuesRedacted}
	} else if report.Analysis.Status != "" || report.Gate.Mode != "" || report.Compatibility.EngineVersion != "" || report.SensitiveValuesRedacted {
		run.Properties = &SARIFRunProperties{CloudAttackAnalysis: &report.Analysis, CloudAttackGate: &report.Gate, CloudAttackCompatibility: &report.Compatibility, CloudAttackSensitiveValuesRedacted: report.SensitiveValuesRedacted}
	}

	ruleIDs := make([]string, 0, len(rulesByID))
	for ruleID := range rulesByID {
		ruleIDs = append(ruleIDs, ruleID)
	}
	sort.Strings(ruleIDs)
	for _, ruleID := range ruleIDs {
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, rulesByID[ruleID])
	}

	output := SARIFReport{
		Schema:  sarifSchemaURI,
		Version: "2.1.0",
		Runs:    []SARIFRun{run},
	}
	data, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func sarifLevel(severity string) string {
	switch strings.ToUpper(severity) {
	case "CRITICAL", "HIGH":
		return "error"
	case "MEDIUM":
		return "warning"
	case "LOW":
		return "note"
	default:
		return "warning"
	}
}
