# CI/CD integrations

The Community integrations call the same Go engine and preserve its exit contract: `0` passes the selected gate, `1` means the gate blocked, and `2` means input, argument, or scan execution failed. Every example keeps the raw Terraform plan in a temporary directory and retains only a redacted SARIF report.

## Shared Terraform and OpenTofu plan handling

Use either Terraform or OpenTofu to make JSON in a protected temporary directory. Do not publish the plan or upload it as a pipeline artifact:

```bash
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
if ! terraform init -backend=false >"$work/terraform-init.log" 2>&1; then
  echo "Terraform initialization failed; diagnostic output was withheld" >&2
  exit 2
fi
if ! terraform plan -out="$work/plan.bin" -lock=false >"$work/terraform-plan.log" 2>&1; then
  echo "Terraform planning failed; diagnostic output was withheld" >&2
  exit 2
fi
if ! terraform show -json "$work/plan.bin" >"$work/plan.json" 2>"$work/terraform-show.log"; then
  echo "Terraform JSON conversion failed; diagnostic output was withheld" >&2
  exit 2
fi
# OpenTofu projects can use these commands instead:
# Use the same redirection and generic-error pattern for tofu.
```

Keep the plan generation and scan in the same job so the temporary plan does not enter artifact storage. Redirect Terraform initialization, plan, and JSON conversion diagnostics to files under the same protected temporary directory; emit only a generic error if one of those commands fails. Set `CLOUDATTACK_VERSION` to an exact qualified release version and `CLOUDATTACK_LINUX_AMD64_SHA256` to the SHA-256 from that release manifest. Protect policy, baseline, and exception files as source configuration. Avoid logging command lines containing credentials and avoid printing raw plans or unredacted reports.

The contents of repository configuration, baselines, exceptions, integration YAML, and pull request Terraform plans are untrusted. A pull request can change these files and may also change workflow definitions. If an organization requires a non-weakenable gate, enforce mode, severity, incomplete-analysis policy, and the trusted policy path in a centrally controlled required workflow. Protect repository policy files with `CODEOWNERS` and required review, keep pull request permissions read-only, and never pass release credentials to pull request jobs.

Provision a reviewed, version-pinned Terraform or OpenTofu executable on each runner or use an organization-maintained tool image pinned by digest. These examples assume that tool is installed. Do not grant PR jobs release credentials; the version and archive digest are public integrity metadata, not credentials.

The examples install from a versioned Linux AMD64 archive and verify its SHA-256 before extraction. The GitHub Action also accepts a staged executable when the caller provides its SHA-256, exact version, and source revision; the release-candidate workflow exercises this path against the binary it built and qualified. They run the engine locally with network disabled when the host allows it. Configurable mode and threshold are passed directly to the CLI. Copy a released archive and its manifest into a restricted internal mirror for limited-network environments.

## Qualification status

| Integration | Repository example | Status |
| --- | --- | --- |
| GitHub Actions | [github-actions.yml](github-actions.yml) | Implemented and statically validated; release-candidate workflow exercises the Action against the staged binary. Hosted qualification remains pending execution in GitHub Actions. |
| Jenkins Pipeline | [Jenkinsfile](Jenkinsfile) | Implemented; unqualified on a Jenkins controller/agent. This is a Jenkinsfile only; there is no Java plugin. |
| Azure DevOps | [azure-pipelines.yml](azure-pipelines.yml) | Implemented; unqualified on Azure DevOps hosted agents. |
| Bitbucket Pipelines | [bitbucket-pipelines.yml](bitbucket-pipelines.yml) | Implemented; unqualified on Bitbucket hosted runners. |
| GitLab CI/CD | [gitlab-ci.yml](gitlab-ci.yml) | Implemented; unqualified on GitLab runners. |

The current implementation scope does not include Marketplace extensions, a Bitbucket Pipe package, GitLab Catalog publishing, or the native Jenkins plugin. Platform examples are CI usage patterns. They do not perform cloud credential setup or live-cloud scanning.
