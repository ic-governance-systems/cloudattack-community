# Offline installation and use

CloudAttack's static analysis does not require an account, cloud credentials, or external service. An offline installation can use a release archive and checksum file copied through the organization's approved software-transfer process.

1. On a connected staging machine, retrieve the exact release archive, `checksums.txt`, `release-manifest.json`, `compatibility.json`, and any signature or attestation bundle. Record the selected version and source revision.
2. Verify the archive digest against both `checksums.txt` and `release-manifest.json`. Verify the release signature or GitHub build attestation where available. Do not trust a checksum file transferred separately from an authenticated source.
3. Transfer the verified files through the approved offline channel, then recheck the digest on the destination machine.
4. Extract the platform archive to a protected tool directory and verify `cloudattack version` reports the expected version and revision.
5. Run scans with local input files. Store reports, unredacted baselines, and raw Terraform plans using the organization's restricted data-handling process.

The scanner itself does not download rules, send telemetry, enforce commercial scan limits, or call cloud APIs. Artifact verification and release publication are separate operations and may need network access on the staging machine. A fully disconnected environment can verify checksums from a trusted out-of-band digest, but cannot query online transparency or attestation services.

For a no-install source build, transfer the reviewed source and Go modules through the same approved process, then verify modules with `go mod verify` and build in the offline environment.
