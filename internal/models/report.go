package models

type Report struct {
	Summary                 string                `json:"summary"`
	Findings                []Finding             `json:"findings"`
	SourceType              string                `json:"-"`
	Provenance              *ScanProvenance       `json:"provenance,omitempty"`
	Analysis                AnalysisCompleteness  `json:"analysis"`
	Gate                    GateEvaluation        `json:"gate"`
	Compatibility           CompatibilityMetadata `json:"compatibility"`
	SensitiveValuesRedacted bool                  `json:"sensitive_values_redacted"`
}

type AnalysisCompleteness struct {
	Status  string   `json:"status"`
	Reasons []string `json:"reasons,omitempty"`
}

type GateEvaluation struct {
	Mode              string   `json:"mode"`
	MinimumSeverity   string   `json:"minimum_severity"`
	Decision          string   `json:"decision"`
	IncompletePolicy  string   `json:"incomplete_analysis"`
	EvaluationTimeUTC string   `json:"evaluation_time_utc,omitempty"`
	PolicyFingerprint string   `json:"policy_fingerprint,omitempty"`
	BaselineReference string   `json:"baseline_reference,omitempty"`
	ExceptionRefs     []string `json:"exception_references,omitempty"`
	BlockedFindings   int      `json:"blocked_findings"`
}

type CompatibilityMetadata struct {
	EngineVersion string `json:"engine_version"`
	ReportSchema  string `json:"report_schema"`
	SARIFVersion  string `json:"sarif_version"`
	ActionVersion string `json:"action_version,omitempty"`
}
