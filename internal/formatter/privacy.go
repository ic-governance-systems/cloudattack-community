package formatter

import "cloudattack-community/internal/models"

// RedactSensitiveValues removes identity-bearing infrastructure details from
// an already evaluated report while retaining rule, severity, identity hash,
// risk impact, gate outcome, digest, and completeness contracts.
func RedactSensitiveValues(report *models.Report) {
	if report == nil {
		return
	}
	for i := range report.Findings {
		finding := &report.Findings[i]
		finding.Role = "[REDACTED]"
		finding.Issue = "Sensitive finding details were redacted."
		finding.Impact = "Sensitive infrastructure details were redacted; review the authorized source report for context."
		finding.Path = nil
		finding.ResourceAddress = ""
		finding.PreviousResourceAddress = ""
		finding.RoleAddress = ""
		finding.RelatedAddresses = nil
		finding.Evidence = models.FindingEvidence{Provider: finding.Evidence.Provider, ConditionPresent: finding.Evidence.ConditionPresent}
	}
	if report.Provenance != nil {
		report.Provenance.Repository = nil
	}
	report.SensitiveValuesRedacted = true
}
