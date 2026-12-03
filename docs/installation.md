# CloudAttack Community installation

CloudAttack Community is a local Go CLI and can scan supported AWS IAM JSON or Terraform plan JSON without credentials or network access. The release builder supports Linux AMD64/ARM64, Windows AMD64, and macOS AMD64/ARM64. Windows ARM64 is not advertised.

## Build from source

Install the Go version in `go.mod`, then build from a reviewed source revision:

```sh
go mod verify
go build -trimpath -o cloudattack ./cmd/cloudattack
./cloudattack version
```

Source builds show the development version unless the build injects a verified release version and source revision. This prevents an untagged build from claiming an unreleased version.

## Install a release archive

Choose the archive for the current OS and architecture from a qualified GitHub Release. Verify the SHA-256 value against `checksums.txt` or the release manifest before extracting it. Each archive contains the CLI, the applicable `LICENSE`, and `THIRD_PARTY_NOTICES.md`.

Examples:

```sh
# Linux AMD64
archive=cloudattack_VERSION_linux_amd64.tar.gz
sha256sum --check checksums.txt --ignore-missing
tar -xzf "$archive"
install -m 0755 cloudattack "$HOME/.local/bin/cloudattack"

# macOS ARM64: use the darwin_arm64 archive and shasum -a 256.
# Windows AMD64: use the windows_amd64.zip archive and verify with
# Get-FileHash -Algorithm SHA256 before extracting.
```

Replace `VERSION` with the exact version and compare the printed digest with the manifest entry. The examples intentionally do not claim that an unpublished tag has downloadable binaries.

## Quick scan

```sh
cloudattack scan --terraform-plan tfplan.json --mode report-only --format sarif
```

The default CLI mode is report-only with a HIGH severity threshold and incomplete-analysis blocking. A checked-in `.cloudattack.yml` sets repository policy; explicit CLI flags override it. See [the main README](../README.md#configurable-security-gates) for mode, baseline, exception, and exit-code behavior.
