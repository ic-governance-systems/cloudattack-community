package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"time"

	"cloudattack-community/internal/safeio"
	"gopkg.in/yaml.v3"
)

const (
	FileName    = ".cloudattack.yml"
	MaxFileSize = 1 << 20
	MaxDepth    = 32
	MaxNodes    = 10000
)

type Repository struct {
	Version    int        `yaml:"version"`
	Gate       Gate       `yaml:"gate"`
	Baseline   Baseline   `yaml:"baseline"`
	Exceptions Exceptions `yaml:"exceptions"`
	Privacy    Privacy    `yaml:"privacy"`
}

type Gate struct {
	Mode               string `yaml:"mode"`
	MinimumSeverity    string `yaml:"minimum_severity"`
	IncompleteAnalysis string `yaml:"incomplete_analysis"`
}

type Baseline struct {
	Enabled bool   `yaml:"enabled"`
	Path    string `yaml:"path"`
}

type Exceptions struct {
	Enabled       bool        `yaml:"enabled"`
	RequireReason bool        `yaml:"require_reason"`
	RequireExpiry bool        `yaml:"require_expiry"`
	Entries       []Exception `yaml:"entries"`
}

type Exception struct {
	FindingID string `yaml:"finding_id"`
	Reason    string `yaml:"reason"`
	ExpiresAt string `yaml:"expires_at"`
}

type Privacy struct {
	Telemetry             bool `yaml:"telemetry"`
	RedactSensitiveValues bool `yaml:"redact_sensitive_values"`
}

func Load(path string) (Repository, []byte, error) {
	data, err := safeio.ReadFileLimit(path, MaxFileSize)
	if err != nil {
		return Repository{}, nil, fmt.Errorf("read repository configuration: %w", err)
	}
	var node yaml.Node
	if err := yaml.Unmarshal(data, &node); err != nil {
		return Repository{}, nil, errors.New("invalid repository configuration YAML; details omitted")
	}
	if err := validateNode(&node, 0, new(int)); err != nil {
		return Repository{}, nil, err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var result Repository
	if err := decoder.Decode(&result); err != nil {
		return Repository{}, nil, errors.New("repository configuration contains unknown or invalid fields")
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		return Repository{}, nil, errors.New("repository configuration must contain exactly one YAML document")
	}
	if result.Version != 1 {
		return Repository{}, nil, fmt.Errorf("unsupported repository configuration version %d (supported: 1)", result.Version)
	}
	if result.Gate.Mode != "" && result.Gate.Mode != "report-only" && result.Gate.Mode != "new-or-changed" && result.Gate.Mode != "all" {
		return Repository{}, nil, fmt.Errorf("unsupported gate mode %q", result.Gate.Mode)
	}
	if result.Gate.MinimumSeverity != "" && !validSeverity(result.Gate.MinimumSeverity) {
		return Repository{}, nil, fmt.Errorf("unsupported minimum severity %q", result.Gate.MinimumSeverity)
	}
	if result.Gate.IncompleteAnalysis != "" && result.Gate.IncompleteAnalysis != "block" && result.Gate.IncompleteAnalysis != "report" {
		return Repository{}, nil, errors.New("gate.incomplete_analysis must be block or report")
	}
	if result.Baseline.Enabled && result.Baseline.Path == "" {
		result.Baseline.Path = ".cloudattack-baseline.json"
	}
	if result.Exceptions.Enabled {
		if !result.Exceptions.RequireReason || !result.Exceptions.RequireExpiry {
			return Repository{}, nil, errors.New("exceptions must require a reason and expiry")
		}
		seen := map[string]bool{}
		for _, exception := range result.Exceptions.Entries {
			if exception.FindingID == "" || seen[exception.FindingID] {
				return Repository{}, nil, errors.New("exception entries require unique finding_id values")
			}
			seen[exception.FindingID] = true
			if len(trimSpace(exception.Reason)) == 0 {
				return Repository{}, nil, errors.New("exception entries require a reason")
			}
			expires, err := time.Parse(time.RFC3339, exception.ExpiresAt)
			if err != nil || expires.Location() == nil {
				return Repository{}, nil, fmt.Errorf("exception for finding %q requires RFC3339 expires_at", exception.FindingID)
			}
		}
	} else if len(result.Exceptions.Entries) != 0 {
		return Repository{}, nil, errors.New("exception entries are present while exceptions are disabled")
	}
	if result.Privacy.Telemetry {
		return Repository{}, nil, errors.New("telemetry is unsupported; CloudAttack does not send scan data")
	}
	return result, data, nil
}

func validateNode(node *yaml.Node, depth int, count *int) error {
	if depth > MaxDepth {
		return errors.New("repository configuration exceeds the nesting safety limit")
	}
	if node.Kind == yaml.AliasNode {
		return errors.New("YAML aliases are not supported in repository configuration")
	}
	*count++
	if *count > MaxNodes {
		return errors.New("repository configuration exceeds the node safety limit")
	}
	for _, child := range node.Content {
		if err := validateNode(child, depth+1, count); err != nil {
			return err
		}
	}
	return nil
}

func validSeverity(value string) bool {
	switch upper(value) {
	case "LOW", "MEDIUM", "HIGH", "CRITICAL":
		return true
	default:
		return false
	}
}

func trimSpace(value string) string {
	start, end := 0, len(value)
	for start < end && (value[start] == ' ' || value[start] == '\t' || value[start] == '\r' || value[start] == '\n') {
		start++
	}
	for end > start && (value[end-1] == ' ' || value[end-1] == '\t' || value[end-1] == '\r' || value[end-1] == '\n') {
		end--
	}
	return value[start:end]
}

func upper(value string) string {
	data := []byte(value)
	for i := range data {
		if data[i] >= 'a' && data[i] <= 'z' {
			data[i] -= 'a' - 'A'
		}
	}
	return string(data)
}
