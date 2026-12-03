package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"cloudattack-community/internal/formatter"
	"cloudattack-community/internal/gate"
	"cloudattack-community/internal/models"
	"cloudattack-community/internal/safeio"
)

func runBaseline(args []string) int {
	if len(args) == 0 || args[0] != "create" {
		fmt.Fprintln(os.Stderr, "Usage: cloudattack baseline create --from-report <json-report> --output <baseline-file>")
		return 2
	}
	from, output, err := parseBaselineCreateOptions(args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "Invalid baseline arguments:", formatter.SanitizeText(err.Error()))
		return 2
	}
	data, err := safeio.ReadLimited(from, safeio.MaxJSONBytes)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Failed to read report:", formatter.SanitizeText(err.Error()))
		return 2
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var report formatter.JSONReport
	if err := decoder.Decode(&report); err != nil || ensureJSONEOF(decoder) != nil {
		fmt.Fprintln(os.Stderr, "Report is malformed or contains unsupported fields")
		return 2
	}
	if report.SchemaVersion != "1.2" || report.Analysis.Status != "complete" || report.Tool.Version == "" || report.Privacy.SensitiveValuesRedacted {
		fmt.Fprintln(os.Stderr, "Baseline creation requires a complete CloudAttack JSON report with schema 1.2")
		return 2
	}
	findings := make([]models.Finding, 0, len(report.Findings))
	for _, item := range report.Findings {
		var evidence models.FindingEvidence
		if item.Evidence != nil {
			evidence = *item.Evidence
		}
		findings = append(findings, models.Finding{FindingID: item.FindingID, IdentityStatus: item.IdentityStatus, RuleID: item.RuleID, RuleVersion: item.RuleVersion, Severity: item.Severity, Evidence: evidence})
	}
	baseline, err := gate.BaselineFromFindings(report.Tool.Version, report.SchemaVersion, findings)
	if err != nil {
		fmt.Fprintln(os.Stderr, formatter.SanitizeText(err.Error()))
		return 2
	}
	if err := gate.WriteBaseline(output, baseline); err != nil {
		fmt.Fprintln(os.Stderr, "Failed to write baseline:", formatter.SanitizeText(err.Error()))
		return 2
	}
	fmt.Printf("Created baseline with %d stable findings at %s\n", len(baseline.Findings), formatter.SanitizeText(output))
	return 0
}

func parseBaselineCreateOptions(args []string) (from, output string, err error) {
	for i := 0; i < len(args); i++ {
		name, value, has := splitFlag(args[i])
		if name != "--from-report" && name != "--output" {
			return "", "", fmt.Errorf("unknown argument %q", args[i])
		}
		if !has {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return "", "", fmt.Errorf("%s requires a value", name)
			}
			i++
			value = args[i]
		}
		if value == "" {
			return "", "", fmt.Errorf("%s must not be empty", name)
		}
		if name == "--from-report" {
			from = value
		} else {
			output = value
		}
	}
	if from == "" || output == "" {
		return "", "", errors.New("--from-report and --output are required")
	}
	return from, output, nil
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("trailing data")
		}
		return err
	}
	return nil
}
