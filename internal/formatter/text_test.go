package formatter

import (
	"strings"
	"testing"

	"cloudattack-community/internal/models"
)

func TestToTextAlwaysPrintsPathAndSummary(t *testing.T) {
	report := FromFindings([]models.Finding{
		{
			Severity:    "HIGH",
			Title:       "External Account Trust Relationship",
			Role:        "developer-role",
			Issue:       "External AWS account 123456789012 can assume this role via root trust",
			Impact:      "External AWS account can assume this role and inherit its permissions",
			Path:        []string{"developer-role", "123456789012:root"},
			Limitations: []string{"IAM conditions were not evaluated."},
		},
		{
			Severity: "CRITICAL",
			Title:    "PassRole Risk Detected",
			Role:     "builder-role",
			Issue:    "Can pass role admin-role",
			Impact:   "May enable privilege escalation into higher privilege role",
		},
	})

	output := ToText(report)
	if !strings.Contains(output, "Path:\n  developer-role → 123456789012:root") {
		t.Fatalf("expected formatted path, got:\n%s", output)
	}
	if !strings.Contains(output, "Path:\n  N/A") {
		t.Fatalf("expected N/A path for empty path, got:\n%s", output)
	}
	if !strings.Contains(output, "Summary:\n  2 issues found") {
		t.Fatalf("expected dynamic summary, got:\n%s", output)
	}
	if !strings.Contains(output, "Limitations:\n  - IAM conditions were not evaluated.") {
		t.Fatalf("expected limitations to be rendered, got:\n%s", output)
	}
}

func TestToTextSanitizesUntrustedTerminalText(t *testing.T) {
	output := ToText(FromFindings([]models.Finding{{
		Severity: "HIGH",
		Title:    "Suspicious\x1b[31m\nINJECTED",
		Role:     "role\r\nForged log entry",
		Path:     []string{"resource\u2028forged"},
	}}))
	if strings.ContainsAny(output, "\x1b\r\u2028\u2029") || strings.Contains(output, "\nINJECTED") || strings.Contains(output, "\nForged log entry") || strings.Contains(output, "\nforged") {
		t.Fatalf("text report contains terminal or line injection: %q", output)
	}
}
