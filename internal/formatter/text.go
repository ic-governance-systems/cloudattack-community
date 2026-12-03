package formatter

import (
	"fmt"
	"strings"
	"unicode"

	"cloudattack-community/internal/models"
)

func FromFindings(findings []models.Finding) models.Report {
	return FromFindingsWithSource(findings, "aws-iam-json")
}

// FromFindingsWithSource builds the internal report with its input source metadata.
func FromFindingsWithSource(findings []models.Finding, sourceType string) models.Report {
	return models.Report{
		Summary:    fmt.Sprintf("%d issues found", len(findings)),
		Findings:   findings,
		SourceType: sourceType,
	}
}

func ToText(report models.Report) string {
	var b strings.Builder

	b.WriteString("=== CloudAttack Community Edition ===\n\n")
	if report.Provenance != nil {
		b.WriteString(fmt.Sprintf("Scan ID: %s\n", SanitizeText(report.Provenance.ScanID)))
		b.WriteString(fmt.Sprintf("Scanned at (UTC): %s\n\n", SanitizeText(report.Provenance.TimestampUTC)))
	}

	for _, f := range report.Findings {
		b.WriteString(fmt.Sprintf("[%s] %s\n\n", SanitizeText(f.Severity), SanitizeText(f.Title)))
		if f.RuleID != "" {
			b.WriteString(fmt.Sprintf("Rule ID: %s\n", SanitizeText(f.RuleID)))
		}
		if f.FindingID != "" {
			b.WriteString(fmt.Sprintf("Finding ID: %s\n", SanitizeText(f.FindingID)))
		}
		if f.IdentityStatus != "" {
			b.WriteString(fmt.Sprintf("Identity status: %s\n", SanitizeText(f.IdentityStatus)))
		}
		if f.ChangeClassification != "" {
			b.WriteString(fmt.Sprintf("Change: %s\n", SanitizeText(string(f.ChangeClassification))))
			if f.ChangeSummary != "" {
				b.WriteString(fmt.Sprintf("  %s\n", SanitizeText(f.ChangeSummary)))
			}
			if f.ResourceAddress != "" {
				b.WriteString(fmt.Sprintf("Terraform resource: %s\n", SanitizeText(f.ResourceAddress)))
			}
			b.WriteString("\n")
		}
		if f.RiskImpact != "" {
			b.WriteString(fmt.Sprintf("Risk impact: %s\n", SanitizeText(string(f.RiskImpact))))
			if f.RiskImpactSummary != "" {
				b.WriteString(fmt.Sprintf("  %s\n", SanitizeText(f.RiskImpactSummary)))
			}
		}
		if f.GateOutcome != "" {
			b.WriteString(fmt.Sprintf("Gate outcome: %s\n", SanitizeText(f.GateOutcome)))
		}
		b.WriteString("Role:\n")
		b.WriteString(fmt.Sprintf("  %s\n\n", SanitizeText(f.Role)))
		b.WriteString("Issue:\n")
		b.WriteString(fmt.Sprintf("  %s\n\n", SanitizeText(f.Issue)))
		b.WriteString("Impact:\n")
		b.WriteString(fmt.Sprintf("  %s\n\n", SanitizeText(f.Impact)))
		if len(f.Limitations) > 0 {
			b.WriteString("Limitations:\n")
			for _, limitation := range f.Limitations {
				b.WriteString(fmt.Sprintf("  - %s\n", SanitizeText(limitation)))
			}
			b.WriteString("\n")
		}
		if f.Remediation != "" {
			b.WriteString(fmt.Sprintf("Remediation:\n  %s\n\n", SanitizeText(f.Remediation)))
		}
		b.WriteString("Path:\n")
		b.WriteString(fmt.Sprintf("  %s\n\n", formatPath(f.Path)))
		b.WriteString("----------------------------------------\n\n")
	}

	b.WriteString("Summary:\n")
	b.WriteString(fmt.Sprintf("  %s\n", SanitizeText(report.Summary)))
	if report.Gate.Mode != "" {
		b.WriteString(fmt.Sprintf("\nGate: %s (%s, minimum %s)\n", SanitizeText(report.Gate.Decision), SanitizeText(report.Gate.Mode), SanitizeText(report.Gate.MinimumSeverity)))
	}
	if report.Analysis.Status != "" {
		b.WriteString(fmt.Sprintf("Analysis completeness: %s\n", SanitizeText(report.Analysis.Status)))
	}

	b.WriteString("\nNote:\n")
	b.WriteString("  This is the Community Edition (local analysis only).\n")
	b.WriteString("  Advanced attack-path simulation, multi-step privilege escalation analysis, and blast radius insights are available in the full platform.\n")

	return b.String()
}

// Render produces the requested report format. Additional formats can be
// added here without changing scan execution or report construction.
func Render(report models.Report, format string) (string, error) {
	switch strings.ToLower(format) {
	case "text":
		return ToText(report), nil
	case "json":
		return ToJSON(report)
	case "sarif":
		return ToSARIF(report)
	default:
		return "", fmt.Errorf("unsupported format %q (supported formats: text, json, sarif)", format)
	}
}

func formatPath(path []string) string {
	if len(path) == 0 {
		return "N/A"
	}

	var b strings.Builder
	for i, part := range path {
		if i > 0 {
			b.WriteString(" → ")
		}
		b.WriteString(SanitizeText(part))
	}
	return b.String()
}

// SanitizeText keeps untrusted values on one terminal line and removes control
// characters that could inject log lines or ANSI terminal sequences.
func SanitizeText(value string) string {
	return strings.Map(func(character rune) rune {
		if unicode.IsControl(character) || character == '\u2028' || character == '\u2029' {
			return ' '
		}
		return character
	}, value)
}
