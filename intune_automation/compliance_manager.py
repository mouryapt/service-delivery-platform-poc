"""
Intune Endpoint Compliance Manager
Simulates Microsoft Intune compliance policy evaluation, remediation triggering,
and Autopilot provisioning profile management via the Microsoft Graph API.
"""
from __future__ import annotations
import json
import datetime
from dataclasses import dataclass, field
from typing import Any


COMPLIANCE_POLICIES = {
    "baseline_windows": {
        "id": "policy-win-001",
        "name": "Windows Baseline Compliance",
        "platform": "windows10AndLater",
        "rules": {
            "osMinimumVersion": "10.0.19041",
            "bitLockerEnabled": True,
            "antivirusRequired": True,
            "firewallEnabled": True,
            "passwordRequired": True,
            "passwordMinimumLength": 12,
            "storageRequireEncryption": True,
        },
    },
    "defender_atp": {
        "id": "policy-def-001",
        "name": "Microsoft Defender ATP Compliance",
        "platform": "windows10AndLater",
        "rules": {
            "defenderEnabled": True,
            "defenderVersion": "4.18.0",
            "realtimeMonitoringEnabled": True,
            "cloudProtectionEnabled": True,
        },
    },
}

AUTOPILOT_PROFILES = {
    "corporate_standard": {
        "id": "ap-profile-001",
        "displayName": "Corporate Standard Autopilot Profile",
        "outOfBoxExperienceSettings": {
            "hidePrivacySettings": True,
            "hideEULA": True,
            "userType": "standard",
            "deviceUsageType": "singleUser",
            "skipKeyboardSelectionPage": True,
            "hideEscapeLink": True,
        },
        "enrollmentStatusScreenSettings": {
            "hideInstallationProgress": False,
            "allowDeviceUseBeforeProfileAndAppInstallComplete": False,
            "blockDeviceSetupRetryByUser": True,
            "installProgressTimeoutInMinutes": 60,
        },
    }
}

APP_DEPLOYMENT_CONFIGS = {
    "microsoft_365": {
        "id": "app-m365-001",
        "displayName": "Microsoft 365 Apps for Enterprise",
        "publisher": "Microsoft",
        "appType": "officeSuiteApp",
        "deploymentType": "required",
        "targetGroups": ["grp-all-users"],
        "installCommandLine": None,
        "uninstallCommandLine": None,
    },
    "corporate_vpn": {
        "id": "app-vpn-001",
        "displayName": "Corporate VPN Client",
        "publisher": "Palo Alto Networks",
        "appType": "win32LobApp",
        "deploymentType": "required",
        "targetGroups": ["grp-remote-workers"],
        "installCommandLine": "GlobalProtect64.msi /quiet /norestart",
        "uninstallCommandLine": "msiexec /x {PRODUCT_GUID} /quiet",
    },
}


@dataclass
class DeviceComplianceResult:
    device_id: str
    device_name: str
    compliance_state: str  # compliant | noncompliant | unknown | inGracePeriod
    policy_id: str
    failing_rules: list[str] = field(default_factory=list)
    last_check: str = field(default_factory=lambda: datetime.datetime.utcnow().isoformat())
    remediation_triggered: bool = False


class IntuneComplianceManager:
    """Manages endpoint compliance evaluation and remediation via Microsoft Intune."""

    def __init__(self, tenant_id: str, client_id: str):
        self.tenant_id = tenant_id
        self.client_id = client_id
        self._devices: dict[str, dict] = {}
        self._compliance_results: list[DeviceComplianceResult] = []

    def register_device(self, device_id: str, device_name: str, device_properties: dict) -> dict:
        """Register a device and its current properties."""
        device = {
            "deviceId": device_id,
            "deviceName": device_name,
            "properties": device_properties,
            "enrollmentTime": datetime.datetime.utcnow().isoformat(),
        }
        self._devices[device_id] = device
        return device

    def evaluate_compliance(self, device_id: str, policy_name: str) -> DeviceComplianceResult:
        """Evaluate a device against a named compliance policy."""
        device = self._devices.get(device_id)
        if not device:
            raise ValueError(f"Device {device_id} not registered")

        policy = COMPLIANCE_POLICIES.get(policy_name)
        if not policy:
            raise ValueError(f"Policy {policy_name} not found")

        props = device["properties"]
        failing_rules = []

        for rule_name, required_value in policy["rules"].items():
            actual_value = props.get(rule_name)
            if isinstance(required_value, bool):
                if actual_value is not True:
                    failing_rules.append(rule_name)
            elif isinstance(required_value, str):
                if actual_value is None or actual_value < required_value:
                    failing_rules.append(rule_name)
            elif isinstance(required_value, int):
                if actual_value is None or actual_value < required_value:
                    failing_rules.append(rule_name)

        compliance_state = "compliant" if not failing_rules else "noncompliant"
        result = DeviceComplianceResult(
            device_id=device_id,
            device_name=device["deviceName"],
            compliance_state=compliance_state,
            policy_id=policy["id"],
            failing_rules=failing_rules,
        )
        self._compliance_results.append(result)
        return result

    def trigger_remediation(self, result: DeviceComplianceResult) -> dict:
        """Trigger remediation script for a non-compliant device."""
        if result.compliance_state == "compliant":
            return {"status": "skipped", "reason": "device already compliant"}

        actions = []
        for rule in result.failing_rules:
            if "BitLocker" in rule or "Encryption" in rule:
                actions.append({"action": "enable_bitlocker", "rule": rule})
            elif "Antivirus" in rule or "Defender" in rule:
                actions.append({"action": "enable_defender", "rule": rule})
            elif "Firewall" in rule:
                actions.append({"action": "enable_firewall", "rule": rule})
            elif "password" in rule.lower():
                actions.append({"action": "enforce_password_policy", "rule": rule})
            else:
                actions.append({"action": "generic_remediation", "rule": rule})

        result.remediation_triggered = True
        return {
            "status": "triggered",
            "device_id": result.device_id,
            "actions": actions,
            "script": "remediate_compliance.ps1",
            "timestamp": datetime.datetime.utcnow().isoformat(),
        }

    def get_compliance_summary(self) -> dict:
        """Return a compliance summary across all evaluated devices."""
        total = len(self._compliance_results)
        if total == 0:
            return {"total": 0, "compliant": 0, "noncompliant": 0, "compliance_pct": 0.0}

        compliant = sum(1 for r in self._compliance_results if r.compliance_state == "compliant")
        noncompliant = total - compliant
        return {
            "total": total,
            "compliant": compliant,
            "noncompliant": noncompliant,
            "compliance_pct": round(compliant / total * 100, 1),
        }

    def deploy_application(self, app_name: str, target_device_ids: list[str]) -> dict:
        """Simulate deploying an app to a set of devices via Intune."""
        app = APP_DEPLOYMENT_CONFIGS.get(app_name)
        if not app:
            raise ValueError(f"App {app_name} not found in deployment configs")

        deployments = []
        for device_id in target_device_ids:
            if device_id not in self._devices:
                deployments.append({"device_id": device_id, "status": "device_not_found"})
            else:
                deployments.append({
                    "device_id": device_id,
                    "app_id": app["id"],
                    "app_name": app["displayName"],
                    "status": "deployment_queued",
                    "queued_at": datetime.datetime.utcnow().isoformat(),
                })

        return {
            "app_name": app["displayName"],
            "total_targets": len(target_device_ids),
            "queued": sum(1 for d in deployments if d["status"] == "deployment_queued"),
            "failed": sum(1 for d in deployments if d["status"] == "device_not_found"),
            "deployments": deployments,
        }

    def create_autopilot_profile(self, profile_name: str) -> dict:
        """Return the Autopilot provisioning profile configuration."""
        profile = AUTOPILOT_PROFILES.get(profile_name)
        if not profile:
            raise ValueError(f"Autopilot profile {profile_name} not found")
        return {
            "profile_id": profile["id"],
            "name": profile["displayName"],
            "created": True,
            "settings": profile,
        }

    def assign_device_to_profile(self, device_id: str, profile_name: str) -> dict:
        """Assign a device to an Autopilot provisioning profile."""
        if device_id not in self._devices:
            raise ValueError(f"Device {device_id} not found")
        profile = AUTOPILOT_PROFILES.get(profile_name)
        if not profile:
            raise ValueError(f"Autopilot profile {profile_name} not found")
        return {
            "device_id": device_id,
            "profile_id": profile["id"],
            "assignment_status": "assigned",
            "assigned_at": datetime.datetime.utcnow().isoformat(),
        }
