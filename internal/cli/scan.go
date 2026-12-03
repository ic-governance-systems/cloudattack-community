package cli

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"cloudattack-community/internal/config"
	"cloudattack-community/internal/detector"
	"cloudattack-community/internal/formatter"
	"cloudattack-community/internal/gate"
	"cloudattack-community/internal/input"
	"cloudattack-community/internal/models"
	"cloudattack-community/internal/safeio"
	"cloudattack-community/internal/version"
)

type scanOptions struct {
	inputFile             string
	terraformPlan         string
	format                string
	failOn                string
	mode                  string
	minimumSeverity       string
	incompleteAnalysis    string
	configFile            string
	baselineFile          string
	exceptionsFile        string
	outputFile            string
	evaluationTime        string
	modeSet               bool
	minimumSeveritySet    bool
	incompleteAnalysisSet bool
	configSet             bool
	baselineSet           bool
	exceptionsSet         bool
	redactSensitive       bool
	redactSensitiveSet    bool
	scanID                string
	repository            string
	commitSHA             string
	gitReference          string
	pullRequest           string
}

var severityRanks = map[string]int{
	"LOW":      0,
	"MEDIUM":   1,
	"HIGH":     2,
	"CRITICAL": 3,
}

func runScan(args []string) int {
	options, err := parseScanOptions(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Invalid scan arguments:", formatter.SanitizeText(err.Error()))
		return 2
	}

	inputPath := options.inputFile
	if inputPath == "" {
		inputPath = options.terraformPlan
	}
	if options.outputFile != "" && sameFilePath(inputPath, options.outputFile) {
		fmt.Fprintln(os.Stderr, "Refusing to overwrite scan input with report output")
		return 2
	}
	data, err := safeio.ReadLimited(inputPath, safeio.MaxJSONBytes)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Failed to read file:", formatter.SanitizeText(err.Error()))
		return 2
	}

	var findings []models.Finding
	if options.terraformPlan != "" {
		plan, parseErr := input.ParseTerraformPlan(data)
		if parseErr != nil {
			fmt.Fprintln(os.Stderr, "Failed to parse input:", formatter.SanitizeText(parseErr.Error()))
			return 2
		}
		findings = detector.RunTerraformAnalysis(plan)
		detector.AssignFindingIdentities(findings, plan)
	} else {
		roles, parseErr := input.ParseSource(options.sourceType(), data)
		if parseErr != nil {
			fmt.Fprintln(os.Stderr, "Failed to parse input:", formatter.SanitizeText(parseErr.Error()))
			return 2
		}
		findings = detector.RunAnalysis(roles)
		detector.AssignFindingIdentities(findings, models.TerraformPlan{})
	}

	report := formatter.FromFindingsWithSource(findings, options.sourceType())
	policy, err := buildGatePolicy(options)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Invalid gate configuration:", formatter.SanitizeText(err.Error()))
		return 2
	}
	gateResult, err := gate.Evaluate(report.Findings, policy)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Failed to evaluate security gate:", formatter.SanitizeText(err.Error()))
		return 2
	}
	if policy.Baseline != nil && gateResult.Analysis.Status == "complete" {
		report.Findings = gate.IncludeResolvedBaselineFindings(report.Findings, policy.Baseline, policy.BaselineReference)
		gateResult, err = gate.Evaluate(report.Findings, policy)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Failed to evaluate baseline findings:", formatter.SanitizeText(err.Error()))
			return 2
		}
	}
	report.Analysis = gateResult.Analysis
	report.Gate = gateResult.Evaluation
	report.Compatibility = models.CompatibilityMetadata{EngineVersion: Version, ReportSchema: "1.2", SARIFVersion: "2.1.0", ActionVersion: "1.0"}
	provenance, err := buildScanProvenance(options, options.sourceType(), data)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Invalid scan metadata:", formatter.SanitizeText(err.Error()))
		return 2
	}
	report.Provenance = &provenance
	if policy.RedactSensitiveValues {
		formatter.RedactSensitiveValues(&report)
	}
	output, err := formatter.Render(report, options.format)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Failed to format report:", formatter.SanitizeText(err.Error()))
		return 2
	}
	if options.outputFile != "" {
		if err := safeio.WriteAtomic(options.outputFile, []byte(output+"\n")); err != nil {
			fmt.Fprintln(os.Stderr, "Failed to write report:", formatter.SanitizeText(err.Error()))
			return 2
		}
	} else {
		fmt.Println(output)
	}
	if report.Gate.Decision == "blocked" {
		return 1
	}
	return 0
}

func sameFilePath(left, right string) bool {
	leftAbs, leftErr := filepath.Abs(filepath.Clean(left))
	rightAbs, rightErr := filepath.Abs(filepath.Clean(right))
	if leftErr == nil && rightErr == nil {
		if filepath.Clean(leftAbs) == filepath.Clean(rightAbs) || strings.EqualFold(leftAbs, rightAbs) && os.PathSeparator == '\\' {
			return true
		}
	}
	leftInfo, leftErr := os.Stat(left)
	rightInfo, rightErr := os.Stat(right)
	return leftErr == nil && rightErr == nil && os.SameFile(leftInfo, rightInfo)
}

func parseScanOptions(args []string) (scanOptions, error) {
	options := scanOptions{format: "text"}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name, value, hasValue := splitFlag(arg)
		if name == "--no-redact-sensitive" {
			if hasValue {
				return scanOptions{}, errors.New("--no-redact-sensitive does not take a value")
			}
			options.redactSensitiveSet, options.redactSensitive = true, false
			continue
		}
		if name == "--redact-sensitive" && !hasValue {
			options.redactSensitiveSet, options.redactSensitive = true, true
			continue
		}
		switch name {
		case "--input", "--terraform-plan", "--format", "--fail-on", "--scan-id", "--repository", "--commit-sha", "--git-ref", "--pull-request", "--mode", "--minimum-severity", "--incomplete-analysis", "--config", "--baseline", "--exceptions", "--output", "--evaluation-time", "--redact-sensitive":
			if !hasValue {
				if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
					return scanOptions{}, fmt.Errorf("%s requires a value", name)
				}
				i++
				value = args[i]
			}
			switch name {
			case "--input":
				options.inputFile = value
			case "--terraform-plan":
				options.terraformPlan = value
			case "--format":
				options.format = strings.ToLower(value)
			case "--fail-on":
				options.failOn = strings.ToUpper(value)
			case "--mode":
				options.mode, options.modeSet = strings.ToLower(value), true
			case "--minimum-severity":
				options.minimumSeverity, options.minimumSeveritySet = strings.ToUpper(value), true
			case "--incomplete-analysis":
				options.incompleteAnalysis, options.incompleteAnalysisSet = strings.ToLower(value), true
			case "--config":
				options.configFile, options.configSet = value, true
			case "--baseline":
				options.baselineFile, options.baselineSet = value, true
			case "--exceptions":
				options.exceptionsFile, options.exceptionsSet = value, true
			case "--output":
				options.outputFile = value
			case "--evaluation-time":
				options.evaluationTime = value
			case "--redact-sensitive":
				options.redactSensitiveSet = true
				if !hasValue || strings.EqualFold(value, "true") {
					options.redactSensitive = true
				} else if strings.EqualFold(value, "false") {
					options.redactSensitive = false
				} else {
					return scanOptions{}, errors.New("--redact-sensitive must be true or false")
				}
			case "--scan-id":
				options.scanID = value
			case "--repository":
				options.repository = value
			case "--commit-sha":
				options.commitSHA = value
			case "--git-ref":
				options.gitReference = value
			case "--pull-request":
				options.pullRequest = value
			}
		default:
			return scanOptions{}, fmt.Errorf("unknown argument %q", arg)
		}
	}

	if options.inputFile == "" && options.terraformPlan == "" {
		return scanOptions{}, fmt.Errorf("exactly one input source is required: --input or --terraform-plan")
	}
	if options.inputFile != "" && options.terraformPlan != "" {
		return scanOptions{}, fmt.Errorf("--input and --terraform-plan are mutually exclusive")
	}
	if options.format != "text" && options.format != "json" && options.format != "sarif" {
		return scanOptions{}, fmt.Errorf("unsupported format %q (supported formats: text, json, sarif)", options.format)
	}
	if options.failOn != "" {
		if _, ok := severityRanks[options.failOn]; !ok {
			return scanOptions{}, fmt.Errorf("unsupported --fail-on value %q (supported values: low, medium, high, critical)", options.failOn)
		}
	}
	if options.modeSet && options.mode != "report-only" && options.mode != "new-or-changed" && options.mode != "all" {
		return scanOptions{}, fmt.Errorf("unsupported --mode value %q", options.mode)
	}
	if options.minimumSeveritySet {
		if _, ok := severityRanks[options.minimumSeverity]; !ok {
			return scanOptions{}, fmt.Errorf("unsupported --minimum-severity value %q", options.minimumSeverity)
		}
	}
	if options.incompleteAnalysisSet && options.incompleteAnalysis != "block" && options.incompleteAnalysis != "report" {
		return scanOptions{}, errors.New("--incomplete-analysis must be block or report")
	}
	if options.evaluationTime != "" {
		if _, err := time.Parse(time.RFC3339, options.evaluationTime); err != nil {
			return scanOptions{}, errors.New("--evaluation-time must be an RFC3339 timestamp")
		}
	}
	if options.configSet && options.configFile == "" {
		return scanOptions{}, errors.New("--config path must not be empty")
	}
	if options.baselineSet && options.baselineFile == "" {
		return scanOptions{}, errors.New("--baseline path must not be empty")
	}
	if options.exceptionsSet && options.exceptionsFile == "" {
		return scanOptions{}, errors.New("--exceptions path must not be empty")
	}
	if options.outputFile == "" && containsFlag(args, "--output") {
		return scanOptions{}, errors.New("--output path must not be empty")
	}
	if err := validateScanMetadata(options); err != nil {
		return scanOptions{}, err
	}

	return options, nil
}

func containsFlag(args []string, name string) bool {
	for _, arg := range args {
		flag, _, _ := splitFlag(arg)
		if flag == name {
			return true
		}
	}
	return false
}

var (
	scanIDPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	repositoryPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$`)
	commitPattern       = regexp.MustCompile(`^[A-Fa-f0-9]{7,64}$`)
	gitReferencePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/+@-]{0,255}$`)
	pullRequestPattern  = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)
)

func validateScanMetadata(options scanOptions) error {
	if options.scanID != "" && !scanIDPattern.MatchString(options.scanID) {
		return fmt.Errorf("--scan-id must be 1-128 safe ASCII identifier characters")
	}
	if options.repository != "" && !repositoryPattern.MatchString(options.repository) {
		return fmt.Errorf("--repository must be a 1-256 character repository identifier without credentials or whitespace")
	}
	if options.commitSHA != "" && !commitPattern.MatchString(options.commitSHA) {
		return fmt.Errorf("--commit-sha must contain 7-64 hexadecimal characters")
	}
	if options.gitReference != "" && (!gitReferencePattern.MatchString(options.gitReference) || strings.Contains(options.gitReference, "..") || strings.Contains(options.gitReference, "//") || strings.Contains(options.gitReference, "@{") || strings.HasSuffix(options.gitReference, "/") || strings.HasSuffix(options.gitReference, ".") || strings.HasSuffix(options.gitReference, ".lock")) {
		return fmt.Errorf("--git-ref must be 1-256 printable ASCII characters")
	}
	if options.pullRequest != "" && !pullRequestPattern.MatchString(options.pullRequest) {
		return fmt.Errorf("--pull-request must be a positive decimal number of at most 10 digits")
	}
	return nil
}

func buildGatePolicy(options scanOptions) (gate.Policy, error) {
	mode, minimumSeverity, incomplete := "report-only", "HIGH", "block"
	configPath := options.configFile
	if configPath == "" && !options.configSet {
		if _, err := os.Stat(config.FileName); err == nil {
			configPath = config.FileName
		}
	}
	var repositoryConfig config.Repository
	var configBytes []byte
	if configPath != "" {
		loaded, raw, err := config.Load(configPath)
		if err != nil {
			return gate.Policy{}, err
		}
		repositoryConfig, configBytes = loaded, raw
		if repositoryConfig.Gate.Mode != "" {
			mode = repositoryConfig.Gate.Mode
		}
		if repositoryConfig.Gate.MinimumSeverity != "" {
			minimumSeverity = strings.ToUpper(repositoryConfig.Gate.MinimumSeverity)
		}
		if repositoryConfig.Gate.IncompleteAnalysis != "" {
			incomplete = repositoryConfig.Gate.IncompleteAnalysis
		}
	}
	if options.failOn != "" {
		minimumSeverity = options.failOn
		if !options.modeSet {
			mode = "all"
		}
	}
	if options.modeSet {
		mode = options.mode
	}
	if options.minimumSeveritySet {
		minimumSeverity = options.minimumSeverity
	}
	if options.incompleteAnalysisSet {
		incomplete = options.incompleteAnalysis
	}
	if _, ok := severityRanks[minimumSeverity]; !ok {
		return gate.Policy{}, fmt.Errorf("unsupported minimum severity %q", minimumSeverity)
	}
	if options.evaluationTime == "" {
		options.evaluationTime = time.Now().UTC().Format(time.RFC3339Nano)
	}
	evaluationTime, err := time.Parse(time.RFC3339, options.evaluationTime)
	if err != nil {
		return gate.Policy{}, errors.New("evaluation time must be RFC3339")
	}
	policy := gate.Policy{Mode: mode, MinimumSeverity: minimumSeverity, IncompleteAnalysis: incomplete, EvaluationTime: evaluationTime}
	policy.RedactSensitiveValues = repositoryConfig.Privacy.RedactSensitiveValues
	if options.redactSensitiveSet {
		policy.RedactSensitiveValues = options.redactSensitive
	}
	baselinePath := ""
	if options.baselineSet {
		baselinePath = options.baselineFile
	} else if repositoryConfig.Baseline.Enabled {
		baselinePath = repositoryConfig.Baseline.Path
		if !filepath.IsAbs(baselinePath) && configPath != "" {
			baselinePath = filepath.Join(filepath.Dir(configPath), baselinePath)
		}
	}
	if baselinePath != "" {
		baseline, digest, err := gate.LoadBaseline(baselinePath)
		if err != nil {
			return gate.Policy{}, err
		}
		policy.Baseline, policy.BaselineReference = &baseline, digest
	}
	if repositoryConfig.Exceptions.Enabled {
		for _, item := range repositoryConfig.Exceptions.Entries {
			expires, err := time.Parse(time.RFC3339, item.ExpiresAt)
			if err != nil {
				return gate.Policy{}, fmt.Errorf("invalid expiry for exception %q", item.FindingID)
			}
			policy.Exceptions = append(policy.Exceptions, gate.Exception{FindingID: item.FindingID, Reason: item.Reason, ExpiresAt: expires})
		}
	}
	if options.exceptionsSet {
		exceptions, err := gate.ReadExceptions(options.exceptionsFile)
		if err != nil {
			return gate.Policy{}, err
		}
		policy.Exceptions = exceptions
	}
	exceptionRefs := make([]struct{ ID, Expiry, Reason string }, 0, len(policy.Exceptions))
	for _, exception := range policy.Exceptions {
		exceptionRefs = append(exceptionRefs, struct{ ID, Expiry, Reason string }{exception.FindingID, exception.ExpiresAt.UTC().Format(time.RFC3339), exception.Reason})
	}
	sort.Slice(exceptionRefs, func(i, j int) bool {
		if exceptionRefs[i].ID == exceptionRefs[j].ID {
			return exceptionRefs[i].Expiry < exceptionRefs[j].Expiry
		}
		return exceptionRefs[i].ID < exceptionRefs[j].ID
	})
	fingerprintInput := struct {
		Mode, Severity, Incomplete, Baseline string
		Exceptions                           []struct{ ID, Expiry, Reason string }
		ConfigDigest                         string
		RedactSensitiveValues                bool
	}{mode, minimumSeverity, incomplete, policy.BaselineReference, exceptionRefs, "", policy.RedactSensitiveValues}
	if len(configBytes) != 0 {
		digest := sha256.Sum256(configBytes)
		fingerprintInput.ConfigDigest = hex.EncodeToString(digest[:])
	}
	encoded, _ := json.Marshal(fingerprintInput)
	fingerprint := sha256.Sum256(encoded)
	policy.PolicyFingerprint = hex.EncodeToString(fingerprint[:])
	return policy, nil
}

func buildScanProvenance(options scanOptions, sourceType string, inputBytes []byte) (models.ScanProvenance, error) {
	scanID := options.scanID
	if scanID == "" {
		var err error
		scanID, err = newScanID()
		if err != nil {
			return models.ScanProvenance{}, fmt.Errorf("generate scan ID: %w", err)
		}
	}
	digest := sha256.Sum256(inputBytes)
	timestamp := time.Now().UTC()
	if options.evaluationTime != "" {
		parsed, err := time.Parse(time.RFC3339, options.evaluationTime)
		if err != nil {
			return models.ScanProvenance{}, errors.New("evaluation time must be RFC3339")
		}
		timestamp = parsed.UTC()
	}
	provenance := models.ScanProvenance{
		SchemaVersion: "1.1", ScanID: scanID, TimestampUTC: timestamp.Format(time.RFC3339Nano),
		Scanner: models.ScannerProvenance{Name: "cloudattack", Edition: "community", Version: Version, Revision: version.Revision, BuildDate: version.BuildDate},
		Input:   models.InputProvenance{Type: sourceType, DigestAlgorithm: "sha256", ContentDigest: hex.EncodeToString(digest[:]), DigestScope: "raw-input-bytes"},
		Coverage: models.ScanCoverage{Scope: "supported-aws-iam-rules-and-terraform-resource-subset", Limitations: []string{
			"IAM conditions are preserved but not evaluated against runtime context.",
			"Findings describe potential configuration risks; effective permissions and exploitability are not calculated.",
			"Terraform before/after classification is limited to supported resources present in resource_changes.",
		}},
	}
	if options.repository != "" || options.commitSHA != "" || options.gitReference != "" || options.pullRequest != "" {
		provenance.Repository = &models.RepositoryProvenance{Identifier: options.repository, CommitSHA: strings.ToLower(options.commitSHA), GitReference: options.gitReference, PullRequest: options.pullRequest}
	}
	return provenance, nil
}

func newScanID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(raw[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:], nil
}

func (options scanOptions) sourceType() string {
	if options.terraformPlan != "" {
		return input.SourceTerraformPlan
	}
	return input.SourceIAM
}

func splitFlag(arg string) (name, value string, hasValue bool) {
	parts := strings.SplitN(arg, "=", 2)
	name = parts[0]
	if len(parts) == 2 {
		return name, parts[1], true
	}
	return name, "", false
}
