package gate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strings"
	"time"

	"cloudattack-community/internal/models"
	"cloudattack-community/internal/risk"
	"cloudattack-community/internal/rules"
	"cloudattack-community/internal/safeio"
)

const BaselineSchemaVersion = "1.0"

type BaselineDocument struct {
	SchemaVersion string            `json:"schema_version"`
	EngineVersion string            `json:"engine_version"`
	ReportSchema  string            `json:"report_schema"`
	Findings      []BaselineFinding `json:"findings"`
}

type BaselineFinding struct {
	FindingID   string                 `json:"finding_id"`
	RuleID      string                 `json:"rule_id"`
	RuleVersion string                 `json:"rule_version"`
	Severity    string                 `json:"severity"`
	Evidence    models.FindingEvidence `json:"evidence"`
}

type Exception struct {
	FindingID string
	Reason    string
	ExpiresAt time.Time
}

type Policy struct {
	Mode                  string
	MinimumSeverity       string
	IncompleteAnalysis    string
	EvaluationTime        time.Time
	PolicyFingerprint     string
	Baseline              *BaselineDocument
	BaselineReference     string
	Exceptions            []Exception
	RedactSensitiveValues bool
}

type Result struct {
	Evaluation models.GateEvaluation
	Analysis   models.AnalysisCompleteness
}

func LoadBaseline(path string) (BaselineDocument, string, error) {
	data, err := safeio.ReadLimited(path, safeio.MaxJSONBytes)
	if err != nil {
		return BaselineDocument{}, "", fmt.Errorf("read baseline: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var baseline BaselineDocument
	if err := decoder.Decode(&baseline); err != nil {
		return BaselineDocument{}, "", errors.New("baseline is malformed or contains unsupported fields")
	}
	if err := ensureEOF(decoder); err != nil {
		return BaselineDocument{}, "", errors.New("baseline contains trailing data")
	}
	if baseline.SchemaVersion != BaselineSchemaVersion || (baseline.ReportSchema != "1.1" && baseline.ReportSchema != "1.2") || baseline.EngineVersion == "" {
		return BaselineDocument{}, "", errors.New("baseline schema or compatibility metadata is missing or unsupported")
	}
	seen := map[string]bool{}
	for _, finding := range baseline.Findings {
		if finding.FindingID == "" || finding.RuleID == "" || finding.RuleVersion == "" || seen[finding.FindingID] {
			return BaselineDocument{}, "", errors.New("baseline finding identities are missing, ambiguous, or duplicated")
		}
		if currentVersion, ok := rules.Version(finding.RuleID); !ok || currentVersion != finding.RuleVersion {
			return BaselineDocument{}, "", fmt.Errorf("baseline contains unsupported rule version for %q", finding.RuleID)
		}
		if severityRank(finding.Severity) < 1 {
			return BaselineDocument{}, "", errors.New("baseline contains an unsupported finding severity")
		}
		seen[finding.FindingID] = true
	}
	sort.Slice(baseline.Findings, func(i, j int) bool { return baseline.Findings[i].FindingID < baseline.Findings[j].FindingID })
	digest := sha256.Sum256(data)
	return baseline, hex.EncodeToString(digest[:]), nil
}

func WriteBaseline(path string, baseline BaselineDocument) error {
	if baseline.SchemaVersion != BaselineSchemaVersion {
		return errors.New("unsupported baseline schema version")
	}
	if baseline.EngineVersion == "" || (baseline.ReportSchema != "1.1" && baseline.ReportSchema != "1.2") {
		return errors.New("baseline compatibility metadata is invalid")
	}
	sort.Slice(baseline.Findings, func(i, j int) bool { return baseline.Findings[i].FindingID < baseline.Findings[j].FindingID })
	data, err := json.MarshalIndent(baseline, "", "  ")
	if err != nil {
		return err
	}
	return safeio.WriteAtomic(path, data)
}

func Evaluate(findings []models.Finding, policy Policy) (Result, error) {
	if policy.Mode != "report-only" && policy.Mode != "new-or-changed" && policy.Mode != "all" {
		return Result{}, fmt.Errorf("unsupported gate mode %q", policy.Mode)
	}
	if severityRank(policy.MinimumSeverity) < 0 {
		return Result{}, fmt.Errorf("unsupported minimum severity %q", policy.MinimumSeverity)
	}
	if policy.IncompleteAnalysis != "block" && policy.IncompleteAnalysis != "report" {
		return Result{}, fmt.Errorf("unsupported incomplete-analysis policy %q", policy.IncompleteAnalysis)
	}
	if policy.EvaluationTime.IsZero() {
		return Result{}, errors.New("evaluation time is required")
	}
	exceptions := make(map[string]Exception, len(policy.Exceptions))
	for _, exception := range policy.Exceptions {
		if exception.FindingID == "" || strings.TrimSpace(exception.Reason) == "" || exception.ExpiresAt.IsZero() {
			return Result{}, errors.New("exceptions require a finding ID, reason, and expiry")
		}
		if !exception.ExpiresAt.After(policy.EvaluationTime) {
			return Result{}, fmt.Errorf("exception for finding %q is expired at the evaluation time", exception.FindingID)
		}
		if _, duplicate := exceptions[exception.FindingID]; duplicate {
			return Result{}, fmt.Errorf("duplicate exception for finding %q", exception.FindingID)
		}
		exceptions[exception.FindingID] = exception
	}
	baseline := map[string]BaselineFinding{}
	if policy.Baseline != nil {
		if policy.Baseline.SchemaVersion != BaselineSchemaVersion {
			return Result{}, errors.New("baseline schema is incompatible")
		}
		for _, entry := range policy.Baseline.Findings {
			baseline[entry.FindingID] = entry
		}
	}
	completeness := models.AnalysisCompleteness{Status: "complete"}
	gate := models.GateEvaluation{
		Mode: policy.Mode, MinimumSeverity: strings.ToUpper(policy.MinimumSeverity),
		Decision: "passed", IncompletePolicy: policy.IncompleteAnalysis,
		EvaluationTimeUTC: policy.EvaluationTime.UTC().Format(time.RFC3339Nano),
		PolicyFingerprint: policy.PolicyFingerprint, BaselineReference: policy.BaselineReference,
		ExceptionRefs: []string{},
	}
	for i := range findings {
		finding := &findings[i]
		finding.RuleVersion = defaultRuleVersion(finding.RuleID, finding.RuleVersion)
		entry, hasBaseline := baseline[finding.FindingID]
		if hasBaseline && entry.RuleID != finding.RuleID {
			return Result{}, fmt.Errorf("baseline rule ID for finding %q is incompatible", finding.FindingID)
		}
		if hasBaseline && entry.RuleVersion != finding.RuleVersion {
			return Result{}, fmt.Errorf("baseline rule version for %q is incompatible", finding.RuleID)
		}
		if finding.ChangeClassification == models.ChangeUnknown {
			finding.RiskImpact, finding.RiskImpactSummary = models.RiskChangeUnknown, "Incomplete comparison context prevents a reliable risk classification."
		} else if hasBaseline {
			finding.RiskImpact, finding.RiskImpactSummary = classifyRisk(*finding, entry, true)
		} else if finding.RiskImpact == "" {
			finding.RiskImpact, finding.RiskImpactSummary = classifyRisk(*finding, entry, hasBaseline)
		}
		if severityRank(finding.Severity) < 1 {
			return Result{}, fmt.Errorf("finding %q has an unsupported severity", finding.RuleID)
		}
		if finding.FindingID != "" {
			finding.ChangeID = changeIdentity(*finding)
		}
		if policy.BaselineReference != "" && hasBaseline {
			finding.BaselineReference = policy.BaselineReference
		}
		if finding.ChangeClassification == models.ChangeUnknown || finding.RiskImpact == models.RiskChangeUnknown {
			completeness.Status = "incomplete"
			reason := "change_comparison_unknown"
			if finding.RuleID == "terraform-analysis-unknown" {
				reason = "terraform_analysis_incomplete"
			}
			completeness.Reasons = appendUnique(completeness.Reasons, reason)
		}
		finding.GateOutcome = "reported"
		if policy.Mode == "report-only" || severityRank(finding.Severity) < severityRank(policy.MinimumSeverity) || finding.RiskImpact == models.RiskResolved {
			finding.GateOutcome = "non_blocking"
			continue
		}
		if policy.Mode == "new-or-changed" && finding.RiskImpact != models.RiskIntroduced && finding.RiskImpact != models.RiskMateriallyWorsened {
			finding.GateOutcome = "non_blocking"
			continue
		}
		if exception, ok := exceptions[finding.FindingID]; ok && finding.FindingID != "" {
			finding.ExceptionReference = "finding:" + exception.FindingID
			finding.GateOutcome = "excepted"
			gate.ExceptionRefs = append(gate.ExceptionRefs, finding.ExceptionReference)
			continue
		}
		finding.GateOutcome = "blocked"
		gate.BlockedFindings++
	}
	if completeness.Status == "incomplete" && policy.IncompleteAnalysis == "block" {
		gate.Decision = "blocked"
	}
	if gate.BlockedFindings > 0 {
		gate.Decision = "blocked"
	}
	sort.Strings(completeness.Reasons)
	sort.Strings(gate.ExceptionRefs)
	return Result{Evaluation: gate, Analysis: completeness}, nil
}

func classifyRisk(finding models.Finding, baseline BaselineFinding, hasBaseline bool) (models.RiskImpact, string) {
	if finding.ChangeClassification == models.ChangeUnknown {
		return models.RiskChangeUnknown, "Incomplete comparison context prevents a reliable risk classification."
	}
	if hasBaseline {
		if finding.ChangeClassification == models.ChangeResolved {
			return models.RiskResolved, "The finding is resolved in the current comparison."
		}
		if baseline.Severity == finding.Severity && reflect.DeepEqual(baseline.Evidence, finding.Evidence) && hasSecurityFacts(finding.Evidence) && !finding.Evidence.ConditionPresent {
			return models.RiskUnchanged, "Supported finding facts match the selected repository baseline."
		}
		prior := models.Finding{Severity: baseline.Severity, Evidence: baseline.Evidence}
		impact, summary := risk.Compare(prior, finding)
		return impact, summary
	}
	switch finding.ChangeClassification {
	case models.ChangeIntroduced:
		return models.RiskIntroduced, "Risk is present in the planned after state and absent from known before state."
	case models.ChangeResolved:
		return models.RiskResolved, "Risk is absent from the planned after state."
	case models.ChangeUnchanged:
		return models.RiskUnchanged, "Supported Terraform comparison facts are unchanged."
	case models.ChangeChanged:
		return models.RiskChangeUnknown, "The finding changed; supported security facts did not establish a safe risk ordering."
	case models.ChangeUnknown:
		return models.RiskChangeUnknown, "Incomplete comparison context prevents a reliable risk classification."
	}
	if finding.FindingID == "" {
		return models.RiskChangeUnknown, "No stable finding identity is available for baseline correlation."
	}
	if finding.RuleID == "terraform-analysis-unknown" {
		return models.RiskChangeUnknown, "Terraform analysis is incomplete."
	}
	return models.RiskIntroduced, "Finding is present in the current complete input."
}

func defaultRuleVersion(ruleID, value string) string {
	if value == "" {
		if current, ok := rules.Version(ruleID); ok {
			return current
		}
	}
	if value != "" {
		return value
	}
	return "1"
}

func hasSecurityFacts(evidence models.FindingEvidence) bool {
	return len(evidence.PrincipalReferences) > 0 || len(evidence.ActionPatterns) > 0 || len(evidence.ResourcePatterns) > 0
}

func changeIdentity(finding models.Finding) string {
	payload := struct {
		FindingID  string                 `json:"finding_id"`
		RiskImpact models.RiskImpact      `json:"risk_impact"`
		Evidence   models.FindingEvidence `json:"evidence"`
	}{finding.FindingID, finding.RiskImpact, finding.Evidence}
	data, _ := json.Marshal(payload)
	digest := sha256.Sum256(data)
	return "cac1_" + hex.EncodeToString(digest[:])
}

func severityRank(value string) int {
	switch strings.ToUpper(value) {
	case "LOW":
		return 1
	case "MEDIUM":
		return 2
	case "HIGH":
		return 3
	case "CRITICAL":
		return 4
	default:
		return -1
	}
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func ensureEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

func ReadExceptions(path string) ([]Exception, error) {
	data, err := safeio.ReadLimited(path, safeio.MaxJSONBytes)
	if err != nil {
		return nil, fmt.Errorf("read exceptions: %w", err)
	}
	var document struct {
		Version    int `json:"version"`
		Exceptions []struct {
			FindingID string `json:"finding_id"`
			Reason    string `json:"reason"`
			ExpiresAt string `json:"expires_at"`
		} `json:"exceptions"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil || ensureEOF(decoder) != nil || document.Version != 1 {
		return nil, errors.New("exception file must be version 1 JSON with valid fields")
	}
	result := make([]Exception, 0, len(document.Exceptions))
	for _, entry := range document.Exceptions {
		expires, err := time.Parse(time.RFC3339, entry.ExpiresAt)
		if err != nil || strings.TrimSpace(entry.Reason) == "" || entry.FindingID == "" {
			return nil, errors.New("exceptions require finding_id, a reason, and RFC3339 expires_at")
		}
		result = append(result, Exception{FindingID: entry.FindingID, Reason: entry.Reason, ExpiresAt: expires})
	}
	return result, nil
}

func BaselineFromFindings(engineVersion, reportSchema string, findings []models.Finding) (BaselineDocument, error) {
	baseline := BaselineDocument{SchemaVersion: BaselineSchemaVersion, EngineVersion: engineVersion, ReportSchema: reportSchema, Findings: make([]BaselineFinding, 0, len(findings))}
	seen := map[string]bool{}
	for _, finding := range findings {
		if finding.FindingID == "" || finding.IdentityStatus != "stable" || finding.RuleID == "" {
			return BaselineDocument{}, errors.New("cannot create baseline: every finding requires a stable finding identity and rule ID")
		}
		if severityRank(finding.Severity) < 1 {
			return BaselineDocument{}, errors.New("cannot create baseline: unsupported finding severity")
		}
		if seen[finding.FindingID] {
			return BaselineDocument{}, errors.New("cannot create baseline: duplicate finding identity")
		}
		if currentVersion, ok := rules.Version(finding.RuleID); !ok || currentVersion != defaultRuleVersion(finding.RuleID, finding.RuleVersion) {
			return BaselineDocument{}, fmt.Errorf("cannot create baseline: unsupported rule version for %q", finding.RuleID)
		}
		seen[finding.FindingID] = true
		baseline.Findings = append(baseline.Findings, BaselineFinding{FindingID: finding.FindingID, RuleID: finding.RuleID, RuleVersion: defaultRuleVersion(finding.RuleID, finding.RuleVersion), Severity: finding.Severity, Evidence: finding.Evidence})
	}
	return baseline, nil
}

// IncludeResolvedBaselineFindings retains prior findings in complete reports.
// Callers must first establish that current analysis is complete; otherwise
// absence cannot safely be interpreted as resolution.
func IncludeResolvedBaselineFindings(findings []models.Finding, baseline *BaselineDocument, reference string) []models.Finding {
	if baseline == nil {
		return findings
	}
	present := make(map[string]bool, len(findings))
	for _, finding := range findings {
		if finding.FindingID != "" {
			present[finding.FindingID] = true
		}
	}
	for _, entry := range baseline.Findings {
		if present[entry.FindingID] {
			continue
		}
		findings = append(findings, models.Finding{
			RuleID: entry.RuleID, RuleVersion: entry.RuleVersion, FindingID: entry.FindingID, IdentityStatus: "stable",
			Title: "Resolved finding from repository baseline", Severity: entry.Severity, Role: "historical",
			Issue:                "This finding was present in the selected baseline and was not detected in the complete current analysis.",
			Impact:               "The baseline finding remains visible for history and does not block deployment when resolved.",
			ChangeClassification: models.ChangeResolved, ChangeSummary: "The finding was absent from the complete current analysis.",
			RiskImpact: models.RiskResolved, RiskImpactSummary: "The finding was present in the baseline and absent from current complete analysis.",
			GateOutcome: "non_blocking", BaselineReference: reference,
		})
	}
	return findings
}

func FileExists(path string) bool { _, err := os.Stat(path); return err == nil }
