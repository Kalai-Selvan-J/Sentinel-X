# SENTINEL-X Windows security posture audit
# Read-only by default. Firewall remediation requires an explicit switch and confirmation.
# BitLocker is reported only; this script never enables encryption or changes recovery-key settings.

[CmdletBinding()]
param(
    [switch]$EnableFirewallIfOff
)

$ErrorActionPreference = 'Stop'

function Get-Status {
    param([scriptblock]$Check)
    try { & $Check } catch { 'Unknown' }
}

$firewallProfiles = @()
$firewallStatus = 'Unknown'
try {
    $firewallProfiles = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{
            Name = [string]$_.Name
            Enabled = [bool]$_.Enabled
        }
    })
    if ($firewallProfiles.Count -ge 3 -and @($firewallProfiles | Where-Object { -not $_.Enabled }).Count -eq 0) {
        $firewallStatus = 'Enabled'
    } elseif (@($firewallProfiles | Where-Object { -not $_.Enabled }).Count -gt 0) {
        $firewallStatus = 'Disabled'
    }
} catch {
    $firewallStatus = 'Unknown'
}

$defenderStatus = Get-Status {
    $d = Get-MpComputerStatus
    if ($d.AMServiceEnabled -and $d.AntivirusEnabled -and $d.RealTimeProtectionEnabled) { 'Enabled' }
    elseif (-not $d.AMServiceEnabled -or -not $d.AntivirusEnabled -or -not $d.RealTimeProtectionEnabled) { 'Needs attention' }
    else { 'Unknown' }
}

$bitlockerStatus = Get-Status {
    $volumes = @(Get-BitLockerVolume -MountPoint $env:SystemDrive)
    if (-not $volumes -or $volumes.Count -eq 0) { 'Unknown' }
    elseif ($volumes[0].ProtectionStatus -eq 'On' -and $volumes[0].VolumeStatus -eq 'FullyEncrypted') { 'Protected' }
    elseif ($volumes[0].VolumeStatus -eq 'FullyDecrypted') { 'Not encrypted' }
    else { 'Partially encrypted or protection suspended' }
}

$secureBootStatus = Get-Status {
    if (Confirm-SecureBootUEFI) { 'Enabled' } else { 'Disabled' }
}

$uacStatus = Get-Status {
    $value = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA).EnableLUA
    if ($value -eq 1) { 'Enabled' } else { 'Disabled' }
}

$changes = @()
if ($EnableFirewallIfOff -and $firewallStatus -eq 'Disabled') {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Firewall remediation requires an elevated PowerShell window. No changes were made.'
    }
    $answer = Read-Host 'Enable Windows Firewall for Domain, Private, and Public profiles? Type ENABLE to confirm'
    if ($answer -ceq 'ENABLE') {
        Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True
        $changes += 'Enabled Windows Firewall for all profiles after explicit confirmation.'
        $firewallProfiles = @(Get-NetFirewallProfile | ForEach-Object {
            [pscustomobject]@{ Name = [string]$_.Name; Enabled = [bool]$_.Enabled }
        })
        if (@($firewallProfiles | Where-Object { -not $_.Enabled }).Count -eq 0) { $firewallStatus = 'Enabled' }
    } else {
        $changes += 'Firewall remediation cancelled; no firewall settings changed.'
    }
}

$result = [pscustomobject]@{
    Product = 'SENTINEL-X Windows Security Audit'
    TimestampUtc = [DateTime]::UtcNow.ToString('o')
    Firewall = $firewallStatus
    FirewallProfiles = $firewallProfiles
    MicrosoftDefenderRealTimeProtection = $defenderStatus
    SystemDriveEncryption = $bitlockerStatus
    SecureBoot = $secureBootStatus
    UserAccountControl = $uacStatus
    Changes = $changes
    Notes = @(
        'Audit is read-only unless -EnableFirewallIfOff is supplied and the user explicitly confirms.',
        'BitLocker is never enabled or modified automatically. Back up and verify the recovery key before enabling device encryption.',
        'This is a posture check, not antivirus software or a guarantee that a device is secure.'
    )
}

$result | ConvertTo-Json -Depth 5
