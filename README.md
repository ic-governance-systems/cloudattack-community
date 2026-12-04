# CloudAttack Community Edition

## Find dangerous AWS IAM changes before they reach production.

CloudAttack Community Edition is a source-available AWS IAM security tool distributed under the [CloudAttack Community License](LICENSE). It analyses AWS IAM configuration and Terraform plan JSON for risky trust relationships and privilege-escalation patterns. Run it locally or in GitHub Actions as a lightweight CI security gate.

```text
Terraform plan
      ↓
CloudAttack
      ↓
IAM security analysis
      ↓
PASS / FAIL
      ↓
JSON / SARIF / GitHub Actions
```

<!-- Future demo GIF or screenshot: insert here, below the flow and above Quick start. -->

CloudAttack analyses the files you provide. The current supported modes do not require AWS credentials, a CloudAttack account, or an IC Governance Systems service.

## Quick start

Build the CLI from this repository:

```bash
go build -o cloudattack ./cmd/cloudattack
```

### A. Scan existing AWS IAM JSON

```bash
cloudattack scan --input iam.json
```

The input is an AWS IAM JSON document containing supported role data. See [`examples/iam.json`](examples/iam.json).

### B. Scan a Terraform plan

Terraform must produce the plan JSON first; CloudAttack does not execute Terraform.

```bash
terraform plan -out=tfplan
terraform show -json tfplan > tfplan.json

cloudattack scan --terraform-plan tfplan.json
```

### C. Fail CI at a severity threshold

```bash
cloudattack scan \
  --terraform-plan tfplan.json \
  --fail-on high
```

Supported thresholds are `low`, `medium`, `high`, and `critical`. A finding at or above the selected threshold returns exit code `1`. Unknown or incomplete Terraform comparisons block by default under the default incomplete-analysis policy. With `--incomplete-analysis report`, incompleteness alone does not block, though a finding may still block under the selected mode and severity threshold. This does not mean CloudAttack proved exploitability or confirmed a high-severity attack.

### D. Emit JSON or SARIF

```bash
cloudattack scan --terraform-plan tfplan.json --format json
cloudattack scan --terraform-plan tfplan.json --format sarif
```

The default CLI format is text. JSON is a structured report with scan provenance, severity counts, security-gate results, and findings. JSON schema version is `1.2`; SARIF output remains version 2.1.0 and carries additive CloudAttack properties.

Optional explicit provenance flags are `--scan-id`, `--repository`, `--commit-sha`, `--git-ref`, and `--pull-request`. For example:

```bash
cloudattack scan --terraform-plan tfplan.json --format json \
  --repository example/service --commit-sha 0123456789abcdef \
  --git-ref refs/pull/42/merge --pull-request 42
```

CloudAttack generates a UUID scan ID when `--scan-id` is omitted and records a UTC timestamp. `--evaluation-time` fixes that timestamp and exception evaluation point for reproducible runs. Caller-supplied IDs are validated and bounded; callers should use unique values for distinct executions. Repository/commit/reference fields are omitted when not supplied. CloudAttack does not read repository metadata or credentials from environment variables. Provenance values supplied by a caller or GitHub Action are not cryptographically verified by CloudAttack.

The input content digest is SHA-256 over the exact raw bytes read from the input file, including whitespace and line endings; it is not a canonicalized JSON digest. JSON `id` remains the rule ID for compatibility. `rule_id` names the versioned detection rule, `finding_id` identifies a stable occurrence when CloudAttack can establish one, and `change_id` identifies the occurrence and normalized evidence for the current evaluation. Ambiguous occurrences have `identity_status: "ambiguous"` and omit `finding_id`. Finding IDs exclude scan ID and timestamp.

JSON input is limited to 128 MiB and 128 nested levels; duplicate object keys are rejected. Repository YAML configuration is limited to 1 MiB, 32 nested levels, and 10,000 nodes. These documented parser limits protect resources and are not scan quotas.

## Configurable security gates

All three security-gate modes are free and work without registration, account access, telemetry, or scanning limits:

| Mode | Report contents | Blocking behavior |
| --- | --- | --- |
| `report-only` | Current findings and resolved baseline findings | Findings do not block; invalid input and scanner errors still return `2`; incomplete analysis blocks by default. |
| `new-or-changed` | All findings, including historical findings | At or above the threshold, blocks risks supported as introduced or materially worsened. Context-only, reduced, unchanged, resolved, and unknown changes do not count as a proven material increase. Unknown analysis blocks by default. |
| `all` | All current findings and resolved baseline findings | At or above the threshold, blocks findings except resolved ones and findings with a valid exact-finding exception. |

The minimum severity is inclusive: `LOW` blocks LOW/MEDIUM/HIGH/CRITICAL, `MEDIUM` blocks MEDIUM/HIGH/CRITICAL, `HIGH` blocks HIGH/CRITICAL, and `CRITICAL` blocks only CRITICAL. The selected mode applies the following risk and analysis rules:

| Evaluation case | `report-only` | `new-or-changed` | `all` |
| --- | --- | --- | --- |
| Introduced or materially worsened, at/above threshold | Report; does not block | Blocks unless the exact finding has a valid exception | Blocks unless the exact finding has a valid exception |
| Unchanged, reduced, context-only, or resolved | Report; does not block | Does not block | Blocks at threshold except resolved findings; a valid exact-finding exception can suppress an otherwise blocking finding |
| Incomplete analysis without a separate blocking finding | Blocks by default; explicit `--incomplete-analysis report` records and passes | Blocks by default; explicit `report` records and passes | Blocks by default; explicit `report` records and passes |
| Unknown-risk finding at/above threshold | Blocks by default as incomplete; explicit `report` passes the finding | Blocks by default as incomplete; explicit `report` passes the finding because unknown is not proven material increase | Blocks as a current non-resolved finding unless the exact finding has a valid exception; `report` removes only the incompleteness-based block |
| Malformed input/configuration, scanner error, or explicitly configured missing/malformed/incompatible baseline | Execution error (`2`) | Execution error (`2`) | Execution error (`2`) |

Baselines never turn a missing finding into historical risk: a finding absent from a valid baseline is introduced when supported facts establish that classification, and incomparable facts remain unknown. A matching baseline can classify a finding as unchanged only when normalized security facts are comparable. Baseline-only findings remain visible as resolved. Exceptions require a stable finding ID, non-empty reason, and future expiry at the explicit evaluation time; malformed or expired exceptions are execution errors, and exceptions cannot change incomplete-analysis status or suppress unrelated findings. A report-only finding does not need an exception to pass and remains visible in the report.

The default CLI policy is `report-only`, `HIGH`, with incomplete analysis set to `block`. Repository policy is versioned in `.cloudattack.yml`:

```yaml
version: 1
gate:
  mode: new-or-changed
  minimum_severity: HIGH
  incomplete_analysis: block
baseline:
  enabled: true
  path: .cloudattack-baseline.json
exceptions:
  enabled: true
  require_reason: true
  require_expiry: true
  entries: []
privacy:
  telemetry: false
  redact_sensitive_values: true
```

Configuration precedence is built-in defaults, then `.cloudattack.yml` in the working directory (or the file selected by `--config`), then explicit CLI flags. `--fail-on` remains supported and selects `all` mode unless an explicit `--mode` is also supplied. `--minimum-severity` sets the threshold without selecting a mode. If both severity flags are supplied, `--minimum-severity` wins. CLI values take precedence over configuration.

Use `--incomplete-analysis block` for fail-closed incomplete results or `--incomplete-analysis report` to record typed reasons without blocking on incompleteness. This setting does not turn malformed input or scanner execution errors into successful analysis. Missing, malformed, or incompatible baselines are errors; they never make current risks historical by default.

### CI policy trust boundary

Repository configuration, baselines, exception files, workflow files, Action inputs, and Terraform plan JSON can all be changed by a pull request. If contributors must not weaken enforcement, do not take the required mode, severity threshold, incomplete-analysis behavior, or policy file path from the pull request. Set those values in a centrally controlled required workflow or another protected policy source, and pass security-critical values as explicit CLI/Action arguments. Protect `.cloudattack.yml`, baselines, exceptions, and integration workflows with required review and `CODEOWNERS`. Use read-only permissions for pull request jobs, do not expose release credentials, and do not use `pull_request_target` to execute pull request code. A required status check should come from a workflow whose enforcement definition cannot be changed by the pull request being evaluated.

### Baselines and exceptions

Create a baseline from a complete JSON report. A baseline retains stable finding IDs, rule IDs and versions, severity, and normalized evidence; it does not retain full source policies. Baseline reports must be unredacted so the gate has evidence to compare. Store baselines as protected repository files because they can contain infrastructure identifiers.

```bash
cloudattack scan --terraform-plan tfplan.json --format json --mode all \
  --no-redact-sensitive --output baseline-source.json
cloudattack baseline create --from-report baseline-source.json \
  --output .cloudattack-baseline.json
```

Enable it in `.cloudattack.yml` or use `--baseline .cloudattack-baseline.json`. Existing findings remain visible and do not block `new-or-changed` when normalized evidence supports that they are unchanged. A text or address change alone does not prove that risk worsened. Missing identity, unknown evidence, unsupported rules, or incomparable facts are reported as incomplete instead of guessed.

An exception applies to one stable `finding_id`. It must include a reason and future RFC 3339 expiry. External exceptions use versioned JSON:

```json
{
  "version": 1,
  "exceptions": [
    {
      "finding_id": "caf1_example",
      "reason": "Tracked risk accepted until the policy migration.",
      "expires_at": "2027-01-31T23:59:59Z"
    }
  ]
}
```

Use `--evaluation-time` for reproducible exception-expiry tests. Exceptions do not affect scanner errors, invalid input, or findings with other identities. Reports retain excepted and non-blocking findings.

## GitHub Actions

CloudAttack is a composite Action for Linux runners. The Terraform plan JSON must already exist before the Action runs. It can consume a versioned released engine when both an exact version and its SHA-256 are provided; the source-build path remains available for compatibility.

```yaml
- name: Terraform plan
  run: |
    work="$(mktemp -d "$RUNNER_TEMP/cloudattack-plan.XXXXXX")"
    echo "CLOUDATTACK_PLAN_DIR=$work" >> "$GITHUB_ENV"
    if ! terraform init -backend=false >"$work/terraform-init.log" 2>&1; then
      echo "Terraform initialization failed; diagnostic output was withheld" >&2
      exit 2
    fi
    if ! terraform plan -out="$work/tfplan" >"$work/terraform-plan.log" 2>&1; then
      echo "Terraform planning failed; diagnostic output was withheld" >&2
      exit 2
    fi
    if ! terraform show -json "$work/tfplan" >"$work/tfplan.json" 2>"$work/terraform-show.log"; then
      echo "Terraform JSON conversion failed; diagnostic output was withheld" >&2
      exit 2
    fi

- name: CloudAttack
  uses: ic-governance-systems/cloudattack-community@v1
  with:
    terraform-plan: ${{ env.CLOUDATTACK_PLAN_DIR }}/tfplan.json
    engine-version: ${{ vars.CLOUDATTACK_ENGINE_VERSION }}
    engine-sha256: ${{ vars.CLOUDATTACK_ENGINE_SHA256 }}
    mode: new-or-changed
    minimum-severity: high
    redact-sensitive: true

- name: Remove temporary Terraform plan files
  if: ${{ always() }}
  run: |
    if [ -n "${CLOUDATTACK_PLAN_DIR:-}" ]; then
      rm -rf -- "$CLOUDATTACK_PLAN_DIR"
    fi
```

For security-sensitive consumers, replace `@v1` with a reviewed immutable commit SHA. Set the two engine variables to the same qualified release version and archive digest from its release manifest; the Action rejects missing or malformed digests.

The Action builds and invokes the CLI against the supplied Terraform plan. It does not execute Terraform or discover live AWS resources.

Action defaults and outputs:

- The Action reads `.cloudattack.yml` when present, so repository mode, threshold, incomplete-analysis, baseline, exception, and privacy settings apply unless an input overrides them.
- If no repository configuration is present and no gate input is set, the Action preserves its legacy blocking behavior: `all` mode at `HIGH` severity.
- `fail-on` remains an optional backward-compatible input; setting it selects `all` mode unless `mode` is also supplied.
- Supported modes are `report-only`, `new-or-changed`, and `all`; the CLI's built-in minimum severity is `HIGH`.
- Sensitive report values are redacted by default unless repository configuration explicitly chooses otherwise.
- `engine-version` and `engine-sha256` together select a released engine archive.
- A controlled workflow can supply a staged executable with `engine-binary-path`, `engine-binary-sha256`, `engine-version`, and `engine-revision`; the Action verifies its digest and version identity before running it.
- `evaluation-time` passes an explicit RFC 3339 time to the engine for reproducible reports and exception-expiry decisions.
- `format` defaults to `sarif`; supported values are `text`, `json`, and `sarif`.
- The report is written atomically in the workspace as `cloudattack.sarif`, `cloudattack.json`, or `cloudattack.txt`.
- The `report-file` output identifies the selected report path.
- Optional `scan-id`, `repository`, `commit-sha`, `git-ref`, and `pull-request` inputs pass explicit provenance values to the CLI. They default to empty and CloudAttack does not infer them from the runner environment.

For explicit provenance in a workflow, set these inputs from trusted workflow context, for example `repository: ${{ github.repository }}` and `commit-sha: ${{ github.sha }}`. Pull request number and ref can be passed the same way when available; CloudAttack does not select or read those context values on its own.

Exit codes are consistent for the CLI and Action:

- `0`: the scan completed and no applicable gate failed.
- `1`: the configured gate blocked, or incomplete analysis used the blocking policy. This code alone does not mean a risk is confirmed exploitable or that a high-severity finding exists.
- `2`: invalid arguments, malformed input, or scan/formatting errors prevented a usable report.

## SARIF and GitHub code scanning

CloudAttack can emit SARIF 2.1.0. Where GitHub code scanning is available, you can upload the report with GitHub’s own SARIF integration:

```yaml
- name: Upload CloudAttack SARIF
  if: ${{ always() }}
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: cloudattack.sarif
  continue-on-error: true
```

Use `if: ${{ always() }}` if the report should remain available when the CloudAttack threshold fails. Code-scanning availability, permissions, and retention depend on the repository and account settings; workflows commonly need `security-events: write`.

The optional upload sends SARIF findings to GitHub through GitHub’s mechanism. It does not send them to IC Governance Systems.

## What CloudAttack detects today

| Capability | Community Edition |
| --- | --- |
| AWS IAM JSON | Supported |
| Terraform plan JSON | Supported |
| Allow statements matching `iam:PassRole`, including IAM action wildcards | Supported |
| `iam:PassRole` resource scope for all roles or IAM role ARNs | Supported |
| External AWS account root trust detection (when the role account is known) | Supported |
| Explicit cross-account AWS role/account trust detection | Supported |
| Any-principal trust detection | Supported |
| Conditional PassRole review findings with an explicit unevaluated-condition caveat | Supported |
| One-hop PassRole/trust risk pattern | Supported; potential only |
| Human-readable text output | Supported |
| JSON output | Supported |
| SARIF 2.1.0 output | Supported |
| Severity gating | Supported |
| GitHub Actions | Supported |
| Local execution | Supported |
| AWS credentials required | No |
| CloudAttack account required | No |

## Terraform risk change classification

Terraform scans run the supported IAM rules against both `resource_changes.change.before` and `.after`, then retain the relevant resource address, role address, statement index, and attachment addresses on findings. This is a configuration-pattern comparison, not effective IAM evaluation.

| Classification | Meaning |
| --- | --- |
| `introduced` | The risk pattern is present after and all relevant before resources are explicitly known absent or risk-free. |
| `changed` | The same rule and Terraform statement context persists, with a change to the analyzed context. This label alone does not mean risk worsened. |
| `resolved` | A prior risk pattern is absent after and all relevant after resources are explicitly known. The finding remains in the report. |
| `unchanged` | The matched pattern and analyzed context are the same in both states. |
| `unknown` | A comparison resource/value is missing, unresolved, ambiguous, or conditions prevent a safe comparison. |

CloudAttack does not infer absence from a resource omitted from `resource_changes`. Unknown IAM values, unresolved role/policy attachments, missing before/after context and conditional findings produce `unknown` results. The default incomplete-analysis policy blocks with exit code `1`, including in report-only mode; `--incomplete-analysis report` can record incomplete results without blocking. Malformed plan or policy input still exits `2`.

Terraform `resource_changes` entries with `mode: "managed"` are eligible for the supported IAM comparison. Entries with `mode: "data"`, including ordinary and deferred `read` actions, are validated against Terraform's recognized action forms and excluded from managed-resource attribution; their unavailable read values do not prove that a managed IAM risk is absent. When `mode` is omitted, CloudAttack treats a recognized IAM resource type as `managed` for compatibility with older plans and existing callers. An explicit mode other than `managed` or `data`, or an unsupported action on a supported managed IAM resource, is a scan error and exits `2`. Unknown fields on a supported managed IAM resource continue to produce unknown findings and fail closed.

Finding change classification and security-risk impact are separate. The report also classifies risk as `introduced`, `materially_worsened`, `reduced`, `unchanged`, `context_only`, `resolved`, or `unknown`. `new-or-changed` blocks only introduced or materially worsened risk at the configured threshold. A context change or Terraform `changed` label is not treated as a risk increase without supported normalized security facts. Incomparable security facts remain `unknown` and are subject to the incomplete-analysis policy. `all` evaluates all non-resolved findings at or above threshold. `report-only` does not block findings but still records the gate decision.

The comparison is limited to IAM roles, inline role policies, managed IAM policies, role-policy attachments and policy attachments represented in Terraform `resource_changes`. Managed policies that are referenced but not represented in the plan cannot be inspected and yield unknown context. Terraform does not provide source file/line attribution through this path, so none is inferred.

## Finding identity and evidence provenance

Each report has `provenance.schema_version: "1.1"`, a scan ID, UTC timestamp, scanner name/edition/version/revision/build date, input type and digest, coverage scope, and explicit limitations. Repository identifier, commit SHA, Git reference and pull request number are optional and appear only when explicitly supplied.

Finding `rule_id` and SARIF `ruleId` identify a rule. `finding_id` is a separate `caf1_` plus lowercase SHA-256 digest over canonical JSON containing the identity algorithm version, rule ID, role identity, Terraform resource identity (when available), and the risk subject. It does not hash full policy documents and does not include scan metadata. Terraform `previous_address` is used as the canonical resource identity only when the move mapping is unique. Statement indexes are evidence only; they do not determine finding IDs. If two findings share the same logical identity anchor or address mapping is ambiguous, IDs are omitted and the finding is marked ambiguous. Finding IDs are hashes, not encryption; role, resource and risk-subject values with low entropy may be guessable.

Identity stability is strongest for Terraform findings with stable resource addresses and distinct risk subjects. IAM JSON without resource addresses can produce ambiguous identities when equivalent occurrences cannot be distinguished. A later scan without a Terraform `previous_address` mapping may identify a moved resource by its new address because CloudAttack does not persist history between scans.

Structured finding evidence includes relevant role/policy references, matched action/resource patterns, principal references where applicable, statement index and whether a condition is present. Policy documents and full condition values are not copied into evidence. Resource addresses, role names, ARNs, principal references, finding issues, and the input digest may reveal infrastructure metadata. Protect reports accordingly; the input digest also enables equality checks against a known input. Provenance is trace metadata, not a signature or attestation.

JSON schema `1.2` adds versioned rule metadata, deterministic change identity, separate risk-impact classification, analysis completeness, gate decisions, policy/baseline/exception context, and compatibility metadata. The legacy JSON `id` keeps its rule-ID meaning. SARIF remains 2.1.0 and adds CloudAttack-specific gate, analysis, and compatibility properties while retaining existing rule/result fields. Existing consumers that read the original JSON 1.1 fields or SARIF 2.1.0 remain supported; consumers that reject unknown JSON properties should account for the additive fields in schema 1.2.

The one-hop analysis is deliberately Community-bounded. It reports a potential PassRole/trust relationship; it does not prove the caller can invoke a service, that the trust is usable in context, or that the target role grants greater privilege. It is not a deep or exhaustive attack graph.

## Example output

```text
=== CloudAttack Community Edition ===

[CRITICAL] PassRole Risk Detected

Role:
  developer-role

Issue:
  Role may pass iam:PassRole permission to admin-role

Impact:
  This permission pattern may let the role pass the target role to an AWS service; CloudAttack does not prove that it is exploitable.

Path:
  N/A

----------------------------------------

[HIGH] Overly Permissive Trust Policy

Role:
  developer-role

Issue:
  Trust statement allows any principal

Impact:
  Any AWS identity may assume this role

Path:
  N/A

----------------------------------------

Summary:
  2 issues found
```

## Privacy and security model

- The CLI analyses input files locally.
- The GitHub Action runs inside the GitHub runner.
- Current supported modes do not require AWS credentials or a CloudAttack account.
- CloudAttack does not send scanned IAM or Terraform data to an IC Governance Systems service.
- Registration and telemetry are not required or sent. Static input scanning does not call an external scan service.
- Reports can reveal infrastructure metadata. `--redact-sensitive` removes role names, issues, impacts, resource addresses, principal references and policy evidence while preserving rule IDs, finding hashes, severity, gate outcomes and completeness. Redacted reports also retain the raw input SHA-256 digest, provider name, rule and finding identifiers, statement indexes, gate and completeness decisions, and scanner provenance. Finding hashes may be guessable for low-entropy identifiers; use access-controlled artifact storage. CloudAttack does not retain full policy statements or policy bodies in redacted reports. The repository config and Action enable redaction by default.
- Report files are written through a temporary file with restrictive permissions and atomically renamed. Existing symbolic-link outputs and parent directories are rejected when checked; this check is not race-proof against a concurrent process changing the output directory. Use an access-controlled output directory and filesystem permissions appropriate for the report.
- Terraform plan JSON may contain secrets or unrelated values. Keep plans and unredacted baseline-source reports out of public artifacts and logs; create them in protected temporary storage and remove them after use.
- If you configure SARIF upload, the findings are sent to GitHub through GitHub’s own integration and are subject to GitHub’s repository and account policies.

## Supported inputs

- AWS IAM JSON role data accepted by the IAM parser.
- Terraform plan JSON produced by `terraform show -json`.
- Terraform plan scanning currently handles IAM roles, inline role policies, managed IAM policies, role-policy attachments, and policy attachments.

Terraform plan JSON is required for Terraform scanning. CloudAttack does not parse raw HCL or run Terraform. If security-critical IAM fields are unsupported, malformed, unknown, or cannot be resolved, analysis can fail explicitly rather than silently passing.

## Supported IAM analysis subset

- Identity-policy statements must have `Effect` (`Allow` or `Deny`), `Action`, and `Resource`. Trust-policy statements must have `Effect`, `Action`, and `Principal`.
- `Deny` statements are preserved but do not create grant findings. Only `Allow` statements are considered for PassRole and trust findings.
- Action matching is case-insensitive and supports IAM `*` and `?` wildcards. A pattern is treated as a PassRole match only if it matches the complete `iam:PassRole` action name; arbitrary substring matches are not used.
- PassRole resources are limited to `*` or IAM role ARN patterns. Other service ARNs are ignored for this rule.
- Trust principals are retained by type. The current checks classify wildcard principals, external AWS account roots, and explicit external AWS account/role/user principals when the role's own AWS account is known. Explicit same-account AWS, Service, and Federated principals are not labelled suspicious by default. Other principal types are preserved but are not classified by the current rules.
- IAM `Condition` blocks are structurally validated and preserved, but are not evaluated. Conditional PassRole findings are emitted as high-severity review items so the default Action gate does not silently pass them, with a limitation explaining the uncertainty. Trust findings retain the same limitation when a condition is present.
- `NotAction`, `NotResource`, and `NotPrincipal` are unsupported and produce an analysis error (exit code `2`) instead of an inferred result. Malformed or incomplete statements, including missing effects, also produce an analysis error.
- These rules identify potential configuration risks. They do not calculate effective permissions, test runtime condition context, prove role assumption, or establish exploitability.

## P1 IAM behavior and output compatibility

P1 requires valid IAM statements to include `Effect`; older sample documents without it now fail analysis instead of being treated as grants. The generic `Suspicious Trust Relationship` classification has been narrowed: explicit external AWS role/account principals use a more specific finding, while same-account, Service, and Federated principals are not automatically flagged. One-hop findings are now titled `Potential PassRole Trust Relationship` so the title does not imply proven privilege escalation. Existing JSON and SARIF formats remain, with an optional `limitations` field added for findings whose conditions are not evaluated. Consumers that key on finding titles or IDs should account for the changed trust/chain classifications.

## Current limitations

CloudAttack Community Edition is intentionally focused:

- AWS IAM only.
- Terraform plan JSON only; no raw HCL parsing.
- No Terraform execution.
- No live AWS discovery and no AWS credentials.
- No Azure or GCP support.
- No SaaS or cloud-telemetry analysis.
- No deep recursive or commercial attack-graph traversal.
- No blast-radius analysis.
- No remediation or remediation simulation.
- No full effective-permission or exhaustive before/after IAM evaluation; change classification is limited to the supported rule/resource subset above.
- Unsupported or unresolvable security-critical Terraform IAM data may fail analysis instead of silently passing.

These boundaries describe the current Community implementation; they are not a claim of complete IAM security coverage.

## Community and advanced platform boundary

Community focuses on local AWS IAM and CI security analysis. A broader platform may provide capabilities such as richer attack-path analysis, remediation and risk intelligence, multi-account or multi-cloud workflows, and enterprise operations. This repository documents the Community boundary only.

## Public Community roadmap

CloudAttack Community remains free and independently usable. Deferred Community-compatible directions include Azure and Entra ID, evaluation of GCP support, Jenkins and other CI/CD integration improvements, package-manager and container distribution, and editor and developer-tool integrations. These are future plans, not current support claims. Marketplace submissions, package publication and automatic registry publication require a separate release approval.

## Releases and version pinning

For GitHub Actions, use:

- `@v1` for major-version-compatible usage.
- `@v1.0.0` for an immutable semantic release tag.
- A full commit SHA when security-sensitive workflows require immutable source pinning.

The CLI version is injected from the selected source tag during release builds; source builds identify themselves as development versions. Release qualification builds the supported archives once, verifies their checksums, creates SBOMs and manifests, then executes those same packages on native platform runners. It accepts semantic prerelease tags such as `v1.1.0-rc.1` and marks GitHub releases with a prerelease suffix as prereleases. Run the workflow from the exact tag with `publish=false`; it uploads the fully qualified candidate under that Actions run ID. A separate `publish=true` run takes that candidate run ID, verifies its tag, revision, checksums, and qualification evidence, then attests and publishes those same files without rebuilding them. Stable publication does not move the major Action alias (`v1`); the `update-major-alias` workflow input defaults to `false`. After a stable release is published, an owner can explicitly authorize a separate alias-only run using `publish=false`, `update-major-alias=true`, and the successful native publication run ID. It verifies the publication run, attested release manifest, public release, and exact tag before moving the alias, then retains evidence. With publication off, workflows still create public Actions logs and upload short-lived workflow artifacts for release candidates and qualification results; public repository readers can access them. No GitHub release or release attestation is created in that path. With publication on, the GitHub artifact attestation is externally visible before the public release is created; if release creation then fails, the attestation may remain visible. Use the digest-bound [publication recovery runbook](docs/release-recovery.md); never rebuild, replace an existing asset, or create duplicate attestations during recovery. Review artifact contents before dispatching qualification. Until a qualified release is published, build from source as described above.

The container workflow accepts the release qualification run ID and consumes its exact candidate files, so container qualification can run before a GitHub release exists. It builds each Linux image once, tests it with restricted resources and network disabled, and saves the tested image with its SBOM and digest record. With `publish=false`, these image archives, SBOMs, and qualification records are also visible as Actions artifacts in a public repository. With `publish=true`, it requires the matching public release, verifies the candidate matches the released assets, then pushes the already tested image from that same workflow run. If a publication partially succeeds, use the [publication recovery runbook](docs/release-recovery.md) to compare each registry's typed manifest, config, layer and index evidence before considering reconciliation. Configure protected version-tag rules and enable GitHub immutable releases in repository settings; workflow checks alone cannot prevent an administrator from moving a tag or editing release assets.

See [installation](docs/installation.md), [offline installation](docs/offline-install.md), and [artifact verification](docs/verification.md) for platform instructions. Release archives include the applicable `LICENSE` file.

## CI/CD integration pack

Examples and qualification notes live in [`docs/integrations/`](docs/integrations/README.md). The pack covers GitHub Actions, a Jenkinsfile, Azure DevOps, Bitbucket Pipelines, and GitLab CI/CD. Examples verify a pinned engine archive, keep raw Terraform plans in temporary storage, and publish only intentionally sanitized reports. A platform-specific example is not described as qualified until it has executed on that host.

## Contributing

Changes should preserve the Community scope and include tests for behavior changes. Run:

```bash
go test ./...
git diff --check
```

## Licence

CloudAttack Community Edition is distributed under the [CloudAttack Community License, version 1.0](LICENSE). That licence grants royalty-free personal and internal organisational use, including internal CI/CD, plus evaluation, research and education, subject to its terms. It does not grant unrestricted commercial-use rights.

The licence restricts commercial redistribution, white-labelling, hosted or managed commercial services for third parties, incorporation of the Software or a substantial portion into competing commercial security products offered to third parties, and certain paid third-party client assessments. Separate written commercial permission is required for those activities. See the licence for the exact terms; this summary does not expand or replace it.

The release archives also include the applicable third-party dependency notice in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

The licence permits internal use by a commercial organisation without a separate commercial licence when the use is for that organisation’s own internal purposes. A consultant or service provider may use CloudAttack for its own internal operations, but analysis directly for paying clients where CloudAttack is a material part of the deliverable or service requires separate written commercial permission. If a proposed use does not clearly fit these terms, seek owner/legal review before relying on it.

This custom licence is source-available and includes field-of-use restrictions; do not describe this release as OSI-defined open-source software. Versions previously released under MIT or another licence remain governed by their applicable earlier licence, as described in section 14 of `LICENSE`.
