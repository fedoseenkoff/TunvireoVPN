# Automated releases

The Release workflow runs on a tag matching `VERSION`, for example `v1.0.0`.
It runs the same tests and packaging commands as CI for macOS arm64, Windows
x64, and Ubuntu amd64 and arm64. It uploads the four installers, SPDX
inventories and SHA-256 checksums after every build succeeds.

The default is a **draft release** with development packages. macOS uses
ad hoc signing when a certificate is absent, Windows builds unsigned, and
Linux produces an unsigned checksum when a GPG key is absent. A mixed set
of development and signed packages can be inspected in the draft.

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
required. See [Windows signing](windows/code-signing.md).

macOS imports the certificate into a temporary runner keychain, signs using
the existing build scripts, submits the DMG for notarization and staples
the ticket. Windows signs both executables before packaging and signs the
MSI after packaging. Linux signs each package's SHA-256 manifest with GPG.
Distribute the GPG public key through a trusted channel for verification.

After completing the [redistribution checks](license-source-manifest.md)
and signed-package acceptance tests, set the Actions repository variable
`RELEASE_PUBLISH` to `true`. With this variable enabled, all three signing
paths must succeed and the release is published automatically. Missing
signing credentials or any build/test/signing error fails the workflow.

## Trigger

Update VERSION and the matching AppVersion.txt, commit the version update
and make sure CI passes. Then create and push the matching tag.

```bash
git tag -a v1.0.0 -m "Tunvireo VPN 1.0.0"
git push origin v1.0.0
```

A tag must point to the intended reviewed source commit. The publishing job
will refuse to overwrite a release that already exists. Review the draft
and artifacts in GitHub Releases before making a development build public.
