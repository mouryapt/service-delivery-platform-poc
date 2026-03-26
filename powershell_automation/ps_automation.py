"""
PowerShell Automation Engine (Python representation)
Simulates generation and validation of PowerShell scripts for:
- Microsoft Graph API automation
- SCEP/PKCS certificate lifecycle management
- SASE/secure access configuration
- Endpoint compliance remediation
"""
from __future__ import annotations
import datetime
import re
from dataclasses import dataclass
from typing import Optional


@dataclass
class PowerShellScript:
    name: str
    purpose: str
    parameters: list[str]
    body: str
    requires_admin: bool = True
    requires_modules: list[str] = None

    def __post_init__(self):
        if self.requires_modules is None:
            self.requires_modules = []

    def render(self) -> str:
        """Render the full PowerShell script with header and body."""
        lines = [
            f"# {self.name}",
            f"# Purpose: {self.purpose}",
            f"# Generated: {datetime.datetime.utcnow().strftime('%Y-%m-%d')}",
            "",
        ]
        if self.requires_admin:
            lines += [
                "#Requires -RunAsAdministrator",
                "",
            ]
        if self.requires_modules:
            for mod in self.requires_modules:
                lines.append(f"#Requires -Module {mod}")
            lines.append("")

        if self.parameters:
            lines.append("param(")
            for p in self.parameters:
                lines.append(f"    {p},")
            lines.append(")")
            lines.append("")

        lines.append(self.body)
        return "\n".join(lines)


class PowerShellAutomationEngine:
    """Generates and validates PowerShell automation scripts for managed services."""

    def generate_graph_user_lifecycle_script(self, action: str) -> PowerShellScript:
        """Generate a Microsoft Graph user lifecycle script (onboard/offboard)."""
        if action not in ("onboard", "offboard"):
            raise ValueError(f"Action must be 'onboard' or 'offboard', got '{action}'")

        if action == "onboard":
            body = '''
Connect-MgGraph -Scopes "User.ReadWrite.All", "Group.ReadWrite.All", "Directory.ReadWrite.All"

$newUser = @{
    displayName = $DisplayName
    userPrincipalName = "$Username@$TenantDomain"
    accountEnabled = $true
    passwordProfile = @{
        forceChangePasswordNextSignIn = $true
        password = "TempP@ss$(Get-Random -Maximum 9999)"
    }
    department = $Department
    jobTitle = $JobTitle
}

$user = New-MgUser @newUser
Write-Host "Created user: $($user.Id)"

# Add to groups
foreach ($groupId in $GroupIds) {
    New-MgGroupMember -GroupId $groupId -DirectoryObjectId $user.Id
    Write-Host "Added to group: $groupId"
}

# Assign license
Set-MgUserLicense -UserId $user.Id `
    -AddLicenses @{SkuId = $LicenseSku} `
    -RemoveLicenses @()

Write-Host "Onboarding complete for $DisplayName"
'''
            return PowerShellScript(
                name="Invoke-EntraUserOnboard.ps1",
                purpose="Onboard a new user to Microsoft Entra ID via Graph API",
                parameters=[
                    "[string]$DisplayName",
                    "[string]$Username",
                    "[string]$TenantDomain",
                    "[string]$Department",
                    "[string]$JobTitle",
                    "[string[]]$GroupIds",
                    "[string]$LicenseSku",
                ],
                body=body.strip(),
                requires_modules=["Microsoft.Graph"],
            )
        else:
            body = '''
Connect-MgGraph -Scopes "User.ReadWrite.All", "Group.ReadWrite.All"

# Disable the account
Update-MgUser -UserId $UserId -AccountEnabled $false
Write-Host "Disabled account: $UserId"

# Revoke all sessions
Revoke-MgUserSignInSession -UserId $UserId
Write-Host "Revoked sign-in sessions"

# Remove from all groups
$memberships = Get-MgUserMemberOf -UserId $UserId
foreach ($group in $memberships) {
    try {
        Remove-MgGroupMemberByRef -GroupId $group.Id -DirectoryObjectId $UserId
        Write-Host "Removed from group: $($group.Id)"
    } catch {
        Write-Warning "Could not remove from group $($group.Id): $_"
    }
}

Write-Host "Offboarding complete for $UserId"
'''
            return PowerShellScript(
                name="Invoke-EntraUserOffboard.ps1",
                purpose="Offboard a user from Microsoft Entra ID, disable account and revoke sessions",
                parameters=["[string]$UserId"],
                body=body.strip(),
                requires_modules=["Microsoft.Graph"],
            )

    def generate_scep_certificate_renewal_script(self) -> PowerShellScript:
        """Generate a SCEP certificate renewal script for Intune-managed devices."""
        body = '''
# Find certificates expiring within threshold
$expiryThreshold = (Get-Date).AddDays($ExpiryDaysThreshold)
$certs = Get-ChildItem -Path "Cert:\\LocalMachine\\My" |
    Where-Object {
        $_.NotAfter -le $expiryThreshold -and
        $_.Subject -like "*$CertSubjectFilter*" -and
        -not $_.HasPrivateKey -eq $false
    }

Write-Host "Found $($certs.Count) certificates expiring within $ExpiryDaysThreshold days"

foreach ($cert in $certs) {
    Write-Host "Processing: $($cert.Subject) | Expires: $($cert.NotAfter)"

    # Trigger Intune SCEP re-enrolment via Graph API
    $body = @{
        deviceId = $env:COMPUTERNAME
        certThumbprint = $cert.Thumbprint
        action = "renewSCEP"
    } | ConvertTo-Json

    try {
        Invoke-MgGraphRequest -Method POST `
            -Uri "https://graph.microsoft.com/beta/deviceManagement/managedDevices/triggerCertificateRenewal" `
            -Body $body `
            -ContentType "application/json"
        Write-Host "Renewal triggered for: $($cert.Thumbprint)"
    } catch {
        Write-Error "Failed to trigger renewal for $($cert.Thumbprint): $_"
    }
}
'''
        return PowerShellScript(
            name="Invoke-SCEPCertificateRenewal.ps1",
            purpose="Scan for expiring SCEP certificates and trigger Intune-managed renewal",
            parameters=[
                "[int]$ExpiryDaysThreshold = 30",
                "[string]$CertSubjectFilter = 'contoso'",
            ],
            body=body.strip(),
            requires_modules=["Microsoft.Graph"],
        )

    def generate_intune_compliance_remediation_script(self) -> PowerShellScript:
        """Generate a compliance remediation script for common Intune failures."""
        body = '''
$remediationResults = @()

# BitLocker
if (-not (Get-BitLockerVolume -MountPoint "C:" -ErrorAction SilentlyContinue).ProtectionStatus -eq "On") {
    Write-Host "Enabling BitLocker..."
    Enable-BitLocker -MountPoint "C:" -EncryptionMethod XtsAes256 -UsedSpaceOnly -RecoveryPasswordProtector
    $remediationResults += "BitLocker: enabled"
}

# Defender Real-time Protection
$defenderStatus = Get-MpPreference
if (-not $defenderStatus.DisableRealtimeMonitoring -eq $false) {
    Set-MpPreference -DisableRealtimeMonitoring $false
    $remediationResults += "Defender real-time protection: enabled"
}

# Windows Firewall
foreach ($profile in @("Domain", "Private", "Public")) {
    $fw = Get-NetFirewallProfile -Profile $profile
    if ($fw.Enabled -ne $true) {
        Set-NetFirewallProfile -Profile $profile -Enabled True
        $remediationResults += "Firewall $profile: enabled"
    }
}

# Force sync to Intune
$intuneKey = "HKLM:\\SOFTWARE\\Microsoft\\Enrollments"
if (Test-Path $intuneKey) {
    Start-Process "C:\\Windows\\System32\\deviceenroller.exe" -ArgumentList "/c /AutoEnrollMDM" -Wait
    $remediationResults += "Intune sync: triggered"
}

Write-Output ($remediationResults | ConvertTo-Json)
'''
        return PowerShellScript(
            name="Invoke-ComplianceRemediation.ps1",
            purpose="Remediate common Intune compliance failures: BitLocker, Defender, Firewall",
            parameters=[],
            body=body.strip(),
        )

    def validate_script(self, script: PowerShellScript) -> dict:
        """Validate a PowerShell script for common issues."""
        issues = []
        rendered = script.render()

        # Check for dangerous patterns
        if re.search(r"rm\s+-rf|Remove-Item.*-Recurse.*-Force", rendered):
            issues.append("WARNING: Recursive force deletion detected — verify intent")
        # Flag hardcoded plain static passwords (not dynamically generated ones)
        if "plaintext" in rendered.lower() or re.search(
            r"password\s*=\s*['\"][A-Za-z0-9!@#$%]{4,}['\"](?!\s*\+)", rendered, re.IGNORECASE
        ):
            # Exclude dynamically constructed passwords (e.g. containing Get-Random)
            if "Get-Random" not in rendered:
                issues.append("WARNING: Possible plaintext password in script")

        # Check for required patterns
        has_error_handling = "-ErrorAction" in rendered or "try {" in rendered
        has_logging = "Write-Host" in rendered or "Write-Output" in rendered or "Write-Log" in rendered

        return {
            "script_name": script.name,
            "valid": len(issues) == 0,
            "issues": issues,
            "has_error_handling": has_error_handling,
            "has_logging": has_logging,
            "line_count": len(rendered.splitlines()),
            "requires_admin": script.requires_admin,
            "modules_required": script.requires_modules,
        }
