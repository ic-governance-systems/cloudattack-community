# Release publication recovery

This runbook covers a publication run that failed after the exact qualified files or images were created. It is a recovery procedure, not permission to publish. Every public state change requires explicit owner approval. Never rebuild, move a semantic release tag, overwrite an asset, or publish from evidence belonging to another run.

## Attestation guard used by new release runs

The current release workflow checks provenance per public asset digest before creating attestations. An attestation for the same bytes from an earlier stable release is not treated as provenance for the new release: its signature, GitHub Actions issuer, repository identity, signer workflow, source tag/revision, successful prior publication run, and matching prior release asset are verified, then the workflow plans a new attestation for the current tag. A cryptographically verified attestation already made by the current tag's publish run is reused only when the signed run identity matches and its attestation step succeeded; this supports resuming after an attestation succeeded but later release creation failed.

The guard reads the paginated repository attestations API and verifies returned bundles with `gh attestation verify`. It treats a valid HTTP 200 empty collection as no existing attestation. A 404 is treated as absence only after repository access and the attestation endpoint have been validated; authentication, rate-limit, malformed-response, signature, provenance, or conflicting-release errors stop publication. Existing releases are routed to the offline recovery planner and are never overwritten by the normal publication job. Only files on the workflow's explicit public release asset list, plus `checksums.txt`, are attestation subjects; internal build files such as `config.yaml` are excluded.

This describes the workflow's checks; it is not evidence that a particular release run or live publication has passed them. The offline recovery checker remains a separate evidence planner and never performs network access or publication.

The offline decision checker is `scripts/publication_recovery.py`. It performs no network access or publication. Its JSON output is an eligibility plan only; it does not execute the listed reconciliation. Conflicting, missing, or unverifiable evidence must stop the procedure.

## Native GitHub Release recovery

Use only the successful `Release qualification` workflow run that produced the qualified artifact. Keep its run ID and artifact ID with the evidence. The qualified artifact is retained for 30 days by the workflow; if it has expired, recovery stops and the release must be qualified again through the approved process.

```sh
REPO=ic-governance-systems/cloudattack-community
TAG=v1.1.0
RUN_ID=EXACT_SUCCESSFUL_QUALIFICATION_RUN_ID
REVISION=EXACT_QUALIFIED_SOURCE_REVISION

gh run view "$RUN_ID" --repo "$REPO" \
  --json workflowName,headSha,event,status,conclusion,headBranch > candidate-run.json
gh run download "$RUN_ID" --repo "$REPO" \
  --name cloudattack-qualified-release --dir qualified-release
python scripts/verify-release-run.py --record candidate-run.json --tag "$TAG" --revision "$REVISION"
python scripts/verify-release.py --dist qualified-release \
  --version "${TAG#v}" --revision "$REVISION" \
  --require-qualified --verify-build-identity
```

Fetch the existing remote tag without changing it and verify its peeled commit. Hash every downloaded file that will be a release asset. Inspect any existing GitHub Release before deciding whether the release is absent or partially present. Download all existing assets and hash them locally. An existing release must have the exact tag, must not be a draft or prerelease, and must resolve to the qualified source revision. Every existing asset must match the candidate SHA-256 for the same filename. Unexpected or conflicting assets stop recovery.

Verify every candidate release asset's GitHub build attestation. A successful command is necessary but the JSON claims must also identify the expected repository, subject digest, `.github/workflows/release.yml`, and `refs/tags/$TAG`. Do not infer verification from the existence of an attestation:

```sh
gh attestation verify qualified-release/ASSET \
  --repo "$REPO" \
  --signer-workflow "$REPO/.github/workflows/release.yml" \
  --source-ref "refs/tags/$TAG" --format json > attestation-ASSET.json
```

Create `native-recovery-evidence.json` from the run, tag, digest, release-asset, and verified attestation evidence. Its required fields are `schema_version`, `repository`, `tag`, `revision`, `candidate_run` (`run_id`, repository, workflow name/path, event, status, conclusion, tag branch, and head SHA), `source_tag` (`name`, peeled commit), `qualified_assets` (filename and SHA-256), `existing_release` (`exists`, an API status of exactly 200 when present or 404 when absent, exact tag, peeled commit, draft/prerelease flags, and downloaded asset filename/digest pairs), and one verified `attestations` record per distinct asset digest. Each attestation record includes the subject SHA-256, `status: verified`, repository, workflow path, source ref, and SLSA provenance predicate type. Missing or unverifiable attestations are a hard stop; recovery reuses verified attestations and never creates, removes, or replaces public attestations.

Run the offline checker. It hashes the downloaded candidate files itself and rejects an incomplete or conflicting evidence record:

```sh
python scripts/publication_recovery.py native \
  --evidence native-recovery-evidence.json \
  --candidate-dir qualified-release \
  --existing-release-dir downloaded-existing-release \
  --output native-recovery-plan.json
```

Omit `--existing-release-dir` only when the evidence records a confirmed HTTP 404 for the release. When the release exists, the checker requires this directory and rehashes every downloaded asset before planning reconciliation.

If no release exists, the plan can authorize consideration of creating one with the existing candidate files. If a matching partial release exists, only its missing, digest-matched assets can be considered for upload. If all assets are already present and exact, no upload is needed. After separate owner approval, use the existing changelog and files from `qualified-release`; do not rebuild. For a new release, the asset list must match the existing release workflow's explicit public asset list. For a partial release, upload only files in `upload_missing_assets`. Never use `--clobber`. Stop if GitHub reports that an asset already exists after preflight; inspect again instead of overwriting it.

After approval, the absent-release command uses only the downloaded, verified files:

```sh
gh release create "$TAG" \
  qualified-release/*.tar.gz qualified-release/*.zip \
  qualified-release/*.sbom.spdx.json qualified-release/*.raw.spdx.json \
  qualified-release/checksums.txt qualified-release/release-manifest.json \
  qualified-release/compatibility.json qualified-release/qualification-results.json \
  qualified-release/CHANGELOG.md qualified-release/README.md qualified-release/LICENSE \
  qualified-release/installation.md qualified-release/offline-install.md \
  qualified-release/verification.md qualified-release/THIRD_PARTY_NOTICES.md \
  --verify-tag --title "CloudAttack Community $TAG" \
  --notes-file qualified-release/CHANGELOG.md
```

For a matching partial Release, run `gh release upload "$TAG" "qualified-release/EXACT_MISSING_FILENAME"` only for each filename listed by the plan. Do not add `--clobber`.

## GHCR and Docker Hub recovery

### CA16-RQ3C-FIX3: published v1.1.0 container recovery

The stable native release is already published. Keep its tag, source revision,
native binaries, and attestations unchanged. The image identity correction is
merged at `41111f9271402f1a43de2b2ff454bc3b7efb2069`; the owner reports that
both `verify` and `retained-container-image-regression` passed for PR #10.
The original v1.1.0 container publication run is `47397510120`; its AMD64 and
ARM64 qualification jobs succeeded, but publication failed before either
registry login. Use only the qualified-container artifacts retained by that
run. Do not substitute the RC5 run or rebuild either image.

The v1.1.0 ARM64 identity failure was a type mismatch: the loaded Docker ID
`sha256:dfb0a08c7f0250dbf14f9b6da1ad627b996728fe52c7ac9ba705fb17f064d73c`
equals the independently verified archive's typed platform-manifest digest.
The corrected verifier independently validates the archive and the loaded
descriptor relationship before accepting that identity. PR #10's retained
image regression is the hosted test evidence; it does not by itself qualify a
registry publication or establish that the failed publication workflow can
use the corrected code.

First inspect the exact failed run and download its two qualified artifacts.
Confirm the run belongs to the stable tag and approved source revision, both
qualification jobs succeeded, both artifacts are present and unexpired, and
their downloaded archive checksums match the recorded artifact metadata. Run
the independent verifier against those files:

```sh
REPO=ic-governance-systems/cloudattack-community
TAG=v1.1.0
REVISION=5862f5a61ca865170a2fca8566a32d114ba90e97
CONTAINER_RUN_ID=47397510120
gh run view "$CONTAINER_RUN_ID" --repo "$REPO" \
  --json workflowName,headSha,event,status,conclusion,headBranch,jobs
gh run download "$CONTAINER_RUN_ID" --repo "$REPO" \
  --pattern 'qualified-container-*' --dir qualified-containers
python scripts/verify-container-artifacts.py \
  --directory qualified-containers --tag "$TAG" --revision "$REVISION"
```

Then collect current read-only observations for both registries and run
`publication_recovery.py container` as described below. A registry authentication
failure or unavailable API response is unknown state, never proof of absence.
Stop if any artifact, qualification record, attestation, registry manifest,
index, layer, executable, or digest is missing, expired, or inconsistent.

**Publication is not authorized by this runbook.** The existing
`container.yml` publication job is bound to code at the stable release tag,
where the old verifier remains, and the `community-release` environment only
accepts version tags. Do not bypass that protected environment with local
`docker push` commands. Recovery requires a separately reviewed workflow or
other owner-approved execution path that runs the corrected verifier, consumes
these exact retained artifacts without rebuilding, records its own workflow
identity, and obtains the existing protected environment approval before any
registry write. That path must recheck both registries immediately before
writing, fail on conflicts, never overwrite tags, and verify the resulting
platform manifests and indexes. Until that path has passed hosted recovery
qualification and the owner has approved publication, the v1.1.0 containers
remain unpublished.

Recover only from the exact successful container qualification run that retains both `qualified-container-amd64` and `qualified-container-arm64`. If either artifact or its source release evidence has expired or is unavailable, stop. The current workflow retains qualification artifacts for 30 days.

```sh
REPO=ic-governance-systems/cloudattack-community
TAG=v1.1.0
REVISION=EXACT_QUALIFIED_SOURCE_REVISION
CONTAINER_RUN_ID=EXACT_SUCCESSFUL_CONTAINER_RUN_ID
gh run download "$CONTAINER_RUN_ID" --repo "$REPO" \
  --pattern 'qualified-container-*' --dir qualified-containers
python scripts/verify-container-artifacts.py \
  --directory qualified-containers --tag "$TAG" --revision "$REVISION"
```

For each of the four immutable platform references (GHCR AMD64/ARM64 and Docker Hub AMD64/ARM64), inspect the exact reference. Treat an authorization, timeout, or server error as unknown state, never as absence. For an existing reference, save the raw platform manifest and compute its SHA-256; require that digest to equal the typed registry manifest digest. Parse its media type, config descriptor, and ordered layer descriptors. Pull that exact platform manifest by digest into an OCI archive while preserving digests, using `skopeo copy --preserve-digests`. Export each archive with the `cloudattack:qualified-$ARCH` reference. Retain the raw manifest and archive; do not publish or retag them during inspection.

For example, after substituting the exact registry and versioned platform reference:

```sh
REPOSITORY=ghcr.io/ic-governance-systems/cloudattack-community
TAG=v1.1.0
ARCH=amd64
PLATFORM_REF="$REPOSITORY:$TAG-$ARCH"
skopeo inspect --raw "docker://$PLATFORM_REF" > registry-evidence/ghcr-amd64-manifest.json
MANIFEST_DIGEST="sha256:$(sha256sum registry-evidence/ghcr-amd64-manifest.json | cut -d ' ' -f 1)"
skopeo copy --override-os linux --override-arch "$ARCH" --preserve-digests \
  "docker://$REPOSITORY@$MANIFEST_DIGEST" \
  "oci-archive:registry-evidence/ghcr-amd64.oci.tar:qualified-$ARCH"
skopeo inspect --raw "docker://$REPOSITORY:$TAG" > registry-evidence/ghcr-index.json
```

Repeat for Docker Hub and both architectures. The example is read-only. If `skopeo copy --preserve-digests` cannot preserve the registry manifest/layer digests, stop and investigate the representation; do not drop the flag to force a conversion.

For each registry, inspect the top-level version tag as raw JSON. If it exists, hash the raw index bytes and require exactly one `linux/amd64` and one `linux/arm64` descriptor, each pointing to that registry's independently verified platform-manifest digest. GHCR and Docker Hub may have different manifest and index digests; compare typed values within each registry. Never compare an image config digest to a manifest digest or an archive checksum.

Build `container-recovery-evidence.json` from the retained qualification files and observations. Its `qualification_run` must record the exact run ID, repository, `.github/workflows/container.yml`, tag, source revision, and successful completed result. Include `schema_version: 1`, repository, tag and revision. Each `qualified_platforms` entry contains architecture, `evidence_verified: true`, `linux/$ARCH`, version, source revision, `LicenseRef-CloudAttack-Community-1.0`, config digest, executable SHA-256, ordered rootfs DiffIDs and original saved-archive SHA-256. For each registry, include the repository and two `platforms` entries keyed by architecture. A present platform entry records status 200, exact `$REPO:$TAG-$ARCH`, raw `manifest_file`, its SHA-256 as `manifest_digest` and unprefixed `manifest_bytes_sha256`, byte size, media type, config descriptor/config digests, ordered layer descriptor digests, `layer_blobs_verified: true`, rootfs DiffIDs, executable SHA-256, version, revision, licence, verified OCI archive checksum, `archive_file`, and `archive_source_ref` exactly `$REPO@$MANIFEST_DIGEST`. An absent entry records `exists: false` and status 404 only. The registry `index` entry uses the exact `$REPO:$TAG` reference and status 200 plus raw index path/digest and its normalized `manifests` platform/digest/size/media-type mapping; a missing index records status 404 only. The offline checker validates the retained qualified artifact bundle again, hashes raw manifest/index files, inspects every pulled OCI archive and checks config, layer descriptors/sizes, DiffIDs, executable, version, revision and licence before producing a plan:

```sh
python scripts/publication_recovery.py container \
  --evidence container-recovery-evidence.json \
  --qualified-container-dir qualified-containers \
  --registry-evidence-dir registry-evidence \
  --output container-recovery-plan.json
```

Matching existing platform images and indexes may be reused only after this verification. Missing platform references are eligible for a later owner-approved push only from the retained image archive associated with the successful qualification run. Do not rebuild an image. A conflicting reference or index, wrong OS/architecture, config, layer descriptor, RootFS DiffID, executable, source revision, version or licence is a hard stop. Do not overwrite or move a versioned registry tag. Before pushing a missing tag, confirm registry-side immutable-tag enforcement or another control that prevents a concurrent writer from assigning it between the 404 check and push. If this cannot be established, stop: the registries do not provide a portable atomic create-if-absent operation through this workflow. Create an index only after both platform manifests in that same registry have been verified; its descriptors must point to those exact registry-specific manifest digests. Never blindly skip an existing tag.

The offline plan is not an authorization token and does not itself provide an approval gate. Even after the plan is conflict-free and registry immutability is established, perform writes only through a reviewed recovery path protected by the configured `community-release` environment. That path must push only the retained qualified image for an exactly confirmed missing platform tag, re-read and verify the pushed platform digest, and create a missing multi-platform index only after both platform manifests in that registry have been verified. It must stop for any existing mismatching/incomplete index, race, tag reassignment, or unknown state; never force or overwrite. Until such a protected path is implemented and qualified, do not perform registry writes manually.

## Registry publication preflight

Before any image push, `container.yml` checks the AMD64, ARM64 and
multi-platform version tags at both GHCR and Docker Hub through authenticated,
HTTPS-only APIs. A confirmed existing manifest blocks publication. Only a
provider-specific, authenticated absence response permits continuation; an
authentication, authorization, rate-limit, network, TLS, redirect, server or
response-validation error is `UNKNOWN` and blocks the job. The same check is
repeated immediately before each architecture-tag write and before index
creation. The six initial destinations are checked before the first registry
write.

GHCR account discovery is selected from the verified source repository owner
type. This project is pinned to the personal GitHub user
`ic-governance-systems` (owner ID `291577855`), so inventory uses the
authenticated-user `/user/packages?package_type=container` endpoint, not an
organization endpoint. During a protected first-package publication, an
optional `GHCR_INVENTORY_TOKEN` classic PAT with `read:packages` is used only
for `/user`, the complete paginated personal package inventory, and owner
identity verification. The workflow's repository-scoped `GITHUB_TOKEN` remains
the only credential used for GHCR registry authentication and writes. If the
inventory token is absent, invalid, incomplete, belongs to another account, or
does not establish the exact package state, first publication remains
`UNKNOWN` and blocks. A verified empty owner inventory must agree with typed
GHCR `NAME_UNKNOWN`; contradictory evidence blocks.

Add the temporary classic PAT only as the `GHCR_INVENTORY_TOKEN` secret in the
existing protected `community-release` environment. Grant `read:packages` only;
do not grant write or delete scopes. The workflow maps it into only the initial
all-destination preflight, the immediate AMD64 recheck, and the post-first-push
read-only package-association check. It is absent from image builds, Docker
login, push, signing, attestation, and qualification steps. After the first
GHCR AMD64 write, a read-only check uses the inventory token only for package
owner and source-repository association verification; the same check uses
`GITHUB_TOKEN` alone for registry access and verifies the exact qualified
config digest and that the pushed manifest digest matches both the registry
response body and `Docker-Content-Digest`.
Subsequent architecture and index checks use `GITHUB_TOKEN` and the existing
Docker Hub credential without requiring owner inventory access. If the package
exists but `GITHUB_TOKEN` cannot access it, publication stops.

The owner creates and configures this temporary credential outside the
repository; the implementation never creates or regenerates it. Once the
first GHCR package has been created and the owner confirms normal
`GITHUB_TOKEN` access, remove the secret from the `community-release`
environment and revoke the PAT in GitHub account settings. Do not include its
value in rehearsal output or evidence. Owner-local read-only rehearsals can
reuse the existing authenticated owner `GH_TOKEN` for inventory while keeping
Docker Hub credentials in their existing environment variables.

Docker Hub authenticates the management API separately from the registry
Bearer exchange. It verifies the exact repository, public visibility, read and
write permissions, and that enabled immutable-tag rules cover every requested
version reference. It fully paginates the management tag inventory and
reconciles it with the authenticated Distribution API tag listing and each
target manifest. A verified existing repository with an empty complete
management inventory may be classified `VERIFIED_EMPTY_REPOSITORY` when the
Distribution API returns an empty tag list or typed `NAME_UNKNOWN`; that error
alone is never proof of absence. Conflicting inventories, missing permissions,
unverified immutability, and incomplete pagination remain `UNKNOWN`. The
preflight never creates repositories and read-only permission checks do not
prove that a later registry write will succeed.

The common result classifications are `EXISTING_REPOSITORY`,
`VERIFIED_EMPTY_REPOSITORY`, `VERIFIED_ABSENT_PACKAGE`, and `UNKNOWN`; target
tag decisions remain `EXISTS`, `CONFIRMED_ABSENT`, or `UNKNOWN`. Both registry
implementations negotiate OCI manifests and indexes and Docker schema 2
manifests and lists. A missing, inaccessible, or ambiguously identified
repository blocks publication.

Preflight is a read-only observation, not an atomic create-if-absent operation.
A tag can be assigned after the check and before a push, and a registry may
accept a later push to that tag. Verify provider immutable-tag controls before
publication; if those controls cannot prevent reassignment, stop. The workflow
rechecks immediately before writes, but that narrows rather than eliminates the
race. Any observed existing or conflicting partial publication blocks the
workflow. The `scripts/registry_preflight.py` command is also usable for an
authenticated read-only availability rehearsal; it prints sanitized registry,
tag, decision, and stable failure-reason fields, never credential material or
raw response bodies. The local rehearsal does not test registry write
permission and is not proof of an atomic create-if-absent.

## Major Action alias

The release workflow input `update-major-alias` defaults to `false`. Stable publication does not move `v1` automatically. After a stable GitHub Release is already published, an owner can dispatch `release.yml` from the exact stable tag with `publish=false` and `update-major-alias=true`. This alias-only mode skips builds, qualification and release publication, requires the existing `community-release` environment, verifies the remote tag and published non-prerelease release, then moves only the major alias to the exact stable commit and uploads an alias-update evidence artifact. If release verification or alias evidence fails, investigate the public ref before retrying.

Dispatch `release.yml` from the stable tag with `publish=false`, `update-major-alias=true`, and `published-run-id` set to the exact successful native publication run ID. The workflow verifies that run, the release manifest's attestation, the public release, and the peeled source revision before moving the alias. It serializes alias workflow runs and checks the previous alias value again immediately before its update. This cannot prevent an administrator or separate tool from changing the ref in the tiny interval between that check and GitHub's update API; protect the alias ref and restrict write access. This separate operation changes a public Git ref and is intentionally excluded from this correction's execution. Do not use the alias-only mode during candidate qualification.
