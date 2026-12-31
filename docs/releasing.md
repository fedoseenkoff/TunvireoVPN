# Automated releases

Public binary publication is currently suspended after the dependency license review. The workflow checks `docs/binary-distribution-status.json` before building. Complete the corresponding-source and notice review documented in [license-source-manifest.md](license-source-manifest.md), assemble and publish the reviewed per-platform source bundles with the matching installers, and update the status for the specific version before resuming the release workflow. Populate `platforms` with entries for `macos-arm64`, `windows-x64`, `linux-amd64` and `linux-arm64`. Each entry must include the reviewed `source_url` (HTTPS), `source_sha256` (SHA-256 of the corresponding-source and notice archive in tar.xz format), and `dependencies` mapping staged relative paths (without `./`) to approved SHA-256 values for every third-party inventory entry. Use original input hashes from the macOS and Ubuntu provenance records and staged hashes on Windows. Clear unresolved findings only when the evidence has been reviewed. The workflow compares all dependency hashes before artifact upload and attaches the four verified source archives to the release. Notices required with a binary must also be included in the package. A changed dependency requires renewed review. CI continues to build packages and upload audit metadata.

The Release workflow runs on a tag consisting of `v` followed by the value in `VERSION`.
It runs the same tests and packaging commands as CI for macOS arm64, Windows
x64, and Ubuntu amd64 and arm64. It uploads the four installers, SPDX
inventories and SHA-256 checksums after every build succeeds.

The workflow publishes a GitHub Release automatically after every platform build
succeeds. When signing secrets are absent, macOS uses ad-hoc signing (`-`),
Windows builds unsigned, and Linux produces an unsigned SHA-256 checksum. When
signing secrets are configured, each platform signs its artifacts automatically.
Set the Actions repository variable `RELEASE_DRAFT` to `true` if you want
releases created as drafts instead of published immediately.

## Configuration

Set repository Actions secrets in Settings → Secrets and variables → Actions.

| Secret | Value |
|---|---|
| MACOS_CERTIFICATE_BASE64 | Base64-encoded Developer ID Application PKCS#12 |
| MACOS_CERTIFICATE_PASSWORD | PKCS#12 password |
| MACOS_SIGN_IDENTITY | Full Developer ID Application signing identity |
| MACOS_NOTARY_KEY_BASE64 | Base64-encoded App Store Connect team API private key (.p8) |
| MACOS_NOTARY_KEY_ID | API key ID |
| MACOS_NOTARY_ISSUER | Team API issuer ID |
| WINDOWS_CERTIFICATE_BASE64 | Base64-encoded PFX usable by SignTool |
| WINDOWS_CERTIFICATE_PASSWORD | PFX password |
| RELEASE_GPG_KEY_BASE64 | Base64-encoded exported GPG private signing key |
| RELEASE_GPG_PASSPHRASE | GPG key passphrase (empty for an unprotected key) |

Use uploadable certificates only where the issuer permits that key storage.
For Windows HSM or SignPath signing, a provider-specific integration is
required.

macOS imports the certificate into a temporary runner keychain, signs using
the existing build scripts, submits the DMG for notarization and staples
the ticket. Windows signs both executables before packaging and signs the
MSI after packaging. Linux signs each package's SHA-256 manifest with GPG.
Distribute the GPG public key through a trusted channel for verification.

To require all signing secrets and fail the workflow if any signing credential
is missing, set the Actions repository variable `REQUIRE_RELEASE_SIGNING` to
`true`.

## Trigger

Update only the root VERSION file, commit the version update
and make sure CI passes. Then create and push the matching tag.

```bash
version="$(tr -d '[:space:]' < VERSION)"
git tag -a "v$version" -m "Tunvireo VPN $version"
git push origin "v$version"
```

A tag must point to the intended reviewed source commit. If a release for the
same tag already exists, the publish job replaces it with the newly built
artifacts.
