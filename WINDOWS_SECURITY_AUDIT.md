# Windows security audit

SENTINEL-X includes an optional PowerShell posture audit for Windows 10/11.

## Run the read-only audit

Open PowerShell and run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\windows_security_audit.ps1
```

The audit reports:
- Windows Firewall status for Domain, Private, and Public profiles
- Microsoft Defender real-time protection status
- System-drive BitLocker/device-encryption status
- UEFI Secure Boot status (where supported)
- User Account Control status

It does not scan files, stop processes, change registry settings, change firewall rules, enable BitLocker, or upload results.

## Optional firewall remediation

Only if the audit reports Firewall as Disabled and you want SENTINEL-X to enable it, open PowerShell as Administrator and run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\windows_security_audit.ps1 -EnableFirewallIfOff
```

The script asks for the exact word `ENABLE` before enabling the Domain, Private, and Public firewall profiles. It does not create broad inbound allow rules. If the device is managed by an organization, ask its administrator first.

## Encryption

The audit only reports the current system-drive encryption state. It does not enable BitLocker or change recovery-key settings. Before enabling device encryption, confirm that the device supports it, back up the recovery key to a safe place, and follow Microsoft's current Windows guidance. Never share a recovery key with SENTINEL-X or upload it to the demo.

## Defender warnings and executable trust

A Windows Defender detection must be investigated by its exact detection name and the file hash. Do not turn off Defender, add exclusions, or use an obfuscator to suppress a warning. The existing C++ companion is unsigned; an unsigned binary can show an unknown-publisher warning. Code signing requires a verifiable publisher certificate and a controlled release process; it does not make a malicious file safe or guarantee that antivirus detections disappear.

This project is an educational prototype, not a replacement for Microsoft Defender, Windows Firewall, BitLocker, or enterprise endpoint protection.
