package risk

import (
	"reflect"
	"regexp"
	"strings"

	"cloudattack-community/internal/models"
)

// Compare uses only normalized findings facts. It intentionally returns
// unknown when a material expansion cannot be proven from those facts.
func Compare(before, after models.Finding) (models.RiskImpact, string) {
	oldSeverity, newSeverity := severity(before.Severity), severity(after.Severity)
	if newSeverity > oldSeverity {
		return models.RiskMateriallyWorsened, "The detected severity increased."
	}
	if newSeverity < oldSeverity {
		return models.RiskReduced, "The detected severity decreased."
	}
	if before.Evidence.ConditionPresent || after.Evidence.ConditionPresent {
		return models.RiskChangeUnknown, "IAM conditions are present; condition semantics are not evaluated."
	}
	if before.Evidence.Provider != after.Evidence.Provider && before.Evidence.Provider != "" && after.Evidence.Provider != "" {
		return models.RiskChangeUnknown, "Provider-specific evidence is incompatible."
	}
	if reflect.DeepEqual(before.Evidence, after.Evidence) {
		if !hasSecurityFacts(before.Evidence) {
			return models.RiskChangeUnknown, "No supported normalized security facts are available for comparison."
		}
		return models.RiskUnchanged, "Supported normalized security facts are unchanged."
	}
	comparisons := [][]string{
		before.Evidence.PrincipalReferences, after.Evidence.PrincipalReferences,
		before.Evidence.ActionPatterns, after.Evidence.ActionPatterns,
		before.Evidence.ResourcePatterns, after.Evidence.ResourcePatterns,
	}
	if allEmpty(comparisons) {
		return models.RiskChangeUnknown, "No supported normalized security facts are available for comparison."
	}
	expanded, reduced, uncertain := false, false, false
	for i := 0; i < len(comparisons); i += 2 {
		wider, narrower, unknown := comparePatterns(comparisons[i], comparisons[i+1])
		expanded = expanded || wider
		reduced = reduced || narrower
		uncertain = uncertain || unknown
	}
	if uncertain || expanded && reduced {
		return models.RiskChangeUnknown, "Normalized security facts changed in a way that cannot be safely ordered."
	}
	if expanded {
		return models.RiskMateriallyWorsened, "Supported principal, action, or resource scope expanded."
	}
	if reduced {
		return models.RiskReduced, "Supported principal, action, or resource scope narrowed."
	}
	return models.RiskContextOnly, "The Terraform context changed without a detected change to supported security facts."
}

func comparePatterns(before, after []string) (expanded, reduced, unknown bool) {
	oldSet, newSet := normalizeSet(before), normalizeSet(after)
	for _, next := range newSet {
		if contains(oldSet, next) || coveredByAny(oldSet, next) {
			continue
		}
		if hasWildcard(next) {
			unknown = true
		} else {
			expanded = true
		}
	}
	for _, old := range oldSet {
		if contains(newSet, old) || coveredByAny(newSet, old) {
			continue
		}
		if old == "*" {
			reduced = true
			continue
		}
		if hasWildcard(old) {
			unknown = true
		} else {
			reduced = true
		}
	}
	return
}

func covers(pattern, value string) bool {
	pattern = strings.ToLower(pattern)
	value = strings.ToLower(value)
	if pattern == value || pattern == "*" {
		return true
	}
	var expression strings.Builder
	expression.WriteByte('^')
	for _, character := range pattern {
		switch character {
		case '*':
			expression.WriteString(".*")
		case '?':
			expression.WriteByte('.')
		default:
			expression.WriteString(regexp.QuoteMeta(string(character)))
		}
	}
	expression.WriteByte('$')
	matched, err := regexp.MatchString(expression.String(), value)
	return err == nil && matched
}

func coveredByAny(patterns []string, value string) bool {
	for _, pattern := range patterns {
		if covers(pattern, value) {
			return true
		}
	}
	return false
}

func hasWildcard(value string) bool { return strings.ContainsAny(value, "*?") }

func normalizeSet(values []string) []string {
	result := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	return result
}

func contains(values []string, value string) bool {
	for _, existing := range values {
		if strings.EqualFold(existing, value) {
			return true
		}
	}
	return false
}

func allEmpty(comparisons [][]string) bool {
	for _, values := range comparisons {
		if len(values) != 0 {
			return false
		}
	}
	return true
}

func hasSecurityFacts(evidence models.FindingEvidence) bool {
	return len(evidence.PrincipalReferences) > 0 || len(evidence.ActionPatterns) > 0 || len(evidence.ResourcePatterns) > 0
}

func severity(value string) int {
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
		return 0
	}
}
