# Windows code-signing setup

Production Windows companion ZIPs are published only after a trusted Authenticode
signature has been applied and verified. Pull-request builds are unsigned test
artifacts and must not be distributed as production releases.

## Certificate requirements

Obtain a genuine publicly trusted Windows code-signing certificate from a
certificate authority that supports code signing for an individual or legal
organization. Complete the provider's identity checks yourself. The publisher
shown by Windows will be the verified certificate subject; it cannot be chosen
independently in this repository.

A self-signed certificate does not establish public Windows publisher trust and
is not an acceptable substitute. A valid Authenticode signature also does not
guarantee immediate SmartScreen reputation or eliminate every warning.

## GitHub Actions secrets

After receiving the certificate, export/download it as a password-protected
PFX/PKCS#12 file containing the private key and certificate chain. Do not commit
the PFX to this repository or send it in chat.

In the repository's Settings → Secrets and variables → Actions, add:

- `WINDOWS_CODESIGN_CERT_BASE64`: Base64 encoding of the complete PFX file.
- `WINDOWS_CODESIGN_CERT_PASSWORD`: The PFX password.

Generate the Base64 value locally in PowerShell without printing the PFX or
password into logs:

```powershell
[Convert]::ToBase64String([IO.File]::ReadAllBytes("C:\path\to\codesign.pfx"))
```

Paste the resulting Base64 string directly into the GitHub secret value field.
Keep the PFX and password private and delete temporary copies when finished.

## Release behavior

The main-branch Windows release workflow imports the PFX only on the GitHub
runner, signs the executable with SHA-256 and an RFC 3161 timestamp, then checks
the Authenticode signature and checksum. If the secrets are missing or the
signature is invalid, the production build fails closed and does not refresh
the downloadable ZIP. Pull-request builds may compile unsigned test artifacts,
but their release information labels them as unsigned test builds.

The workflow uses DigiCert's public timestamp service. If the certificate
provider specifies a different supported RFC 3161 timestamp URL, update the
workflow accordingly.
