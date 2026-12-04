# Verify CloudAttack release artifacts

Use the release manifest to confirm version, source revision, target platform, archive filename, SHA-256 digest, SBOM filename, applicable licence, and the third-party notice digest. Verify each archive before extraction.

Release manifests identify the Community licence using the repository-specific
SPDX `LicenseRef-CloudAttack-Community-1.0`. They enumerate the shipped
runtime components: CloudAttack itself, the Go standard library/runtime, and
`gopkg.in/yaml.v3` v3.0.1. The YAML component retains its mixed `MIT AND
Apache-2.0` obligations. Each archive has a raw Syft SPDX document and a
separate licence-reviewed SPDX document. The reviewed document records the
source revision, archive digest, and raw SBOM digest; the raw scanner output is
preserved unchanged. These identifiers describe the current custom Community
licence and do not indicate an MPL, MIT, or Apache licence for CloudAttack.

## SHA-256 checksums

Linux:

```sh
sha256sum --check checksums.txt
```

macOS:

```sh
shasum -a 256 --check checksums.txt
```

Windows PowerShell:

```powershell
$entry = Get-Content checksums.txt | Where-Object { $_ -match 'cloudattack_VERSION_windows_amd64\.zip$' }
$expected = ($entry -split '\s+')[0]
$actual = (Get-FileHash .\cloudattack_VERSION_windows_amd64.zip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw 'CloudAttack archive digest mismatch' }
```

Replace `VERSION` with the selected release version. Compare with the matching `sha256` in `release-manifest.json` as well. The checksum file cannot contain its own checksum; verify the release manifest and checksum file through the signed GitHub release or an authenticated out-of-band digest.

## GitHub build attestation

For a public repository release with attestations enabled, use GitHub CLI to verify an asset against the expected repository and source workflow. The GitHub release workflow creates the public attestation before it creates the release; an attestation can remain visible if release creation later fails. Follow the [publication recovery runbook](release-recovery.md) to reconcile verified candidate files without recreating attestations or replacing assets:

```sh
gh attestation verify cloudattack_VERSION_linux_amd64.tar.gz \
  --repo ic-governance-systems/cloudattack-community \
  --signer-workflow ic-governance-systems/cloudattack-community/.github/workflows/release.yml \
  --source-ref refs/tags/vVERSION
```

The release manifest states which source revision the binary claims. The platform qualification record confirms native execution of the packaged binary. Attestation verification authenticates build provenance; it does not establish that a finding is exploitable or that the detector covers every IAM behavior.
