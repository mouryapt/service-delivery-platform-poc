"""
Tests for Intune Compliance Manager
12 tests covering compliance evaluation, remediation, app deployment, and Autopilot.
"""
import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from intune_automation.compliance_manager import IntuneComplianceManager


COMPLIANT_DEVICE_PROPS = {
    "osMinimumVersion": "10.0.22000",
    "bitLockerEnabled": True,
    "antivirusRequired": True,
    "firewallEnabled": True,
    "passwordRequired": True,
    "passwordMinimumLength": 14,
    "storageRequireEncryption": True,
}

NONCOMPLIANT_DEVICE_PROPS = {
    "osMinimumVersion": "10.0.17763",  # below threshold
    "bitLockerEnabled": False,
    "antivirusRequired": False,
    "firewallEnabled": True,
    "passwordRequired": True,
    "passwordMinimumLength": 8,  # below threshold
    "storageRequireEncryption": False,
}


@pytest.fixture
def manager():
    return IntuneComplianceManager(tenant_id="test-tenant", client_id="test-client")


@pytest.fixture
def manager_with_devices(manager):
    manager.register_device("dev-001", "LAPTOP-COMPLIANT", COMPLIANT_DEVICE_PROPS)
    manager.register_device("dev-002", "LAPTOP-NONCOMPLIANT", NONCOMPLIANT_DEVICE_PROPS)
    return manager


class TestDeviceRegistration:
    def test_register_device_returns_device_record(self, manager):
        device = manager.register_device("dev-001", "LAPTOP-01", COMPLIANT_DEVICE_PROPS)
        assert device["deviceId"] == "dev-001"
        assert device["deviceName"] == "LAPTOP-01"
        assert "enrollmentTime" in device

    def test_register_multiple_devices(self, manager):
        for i in range(3):
            manager.register_device(f"dev-{i:03d}", f"LAPTOP-{i:03d}", COMPLIANT_DEVICE_PROPS)
        assert len(manager._devices) == 3


class TestComplianceEvaluation:
    def test_compliant_device_passes_baseline_policy(self, manager_with_devices):
        result = manager_with_devices.evaluate_compliance("dev-001", "baseline_windows")
        assert result.compliance_state == "compliant"
        assert len(result.failing_rules) == 0

    def test_noncompliant_device_fails_baseline_policy(self, manager_with_devices):
        result = manager_with_devices.evaluate_compliance("dev-002", "baseline_windows")
        assert result.compliance_state == "noncompliant"
        assert len(result.failing_rules) > 0

    def test_noncompliant_device_identifies_bitlocker_failure(self, manager_with_devices):
        result = manager_with_devices.evaluate_compliance("dev-002", "baseline_windows")
        assert "bitLockerEnabled" in result.failing_rules

    def test_noncompliant_device_identifies_password_length_failure(self, manager_with_devices):
        result = manager_with_devices.evaluate_compliance("dev-002", "baseline_windows")
        assert "passwordMinimumLength" in result.failing_rules

    def test_unknown_device_raises_value_error(self, manager):
        with pytest.raises(ValueError, match="not registered"):
            manager.evaluate_compliance("nonexistent", "baseline_windows")

    def test_unknown_policy_raises_value_error(self, manager_with_devices):
        with pytest.raises(ValueError, match="not found"):
            manager_with_devices.evaluate_compliance("dev-001", "nonexistent_policy")


class TestRemediation:
    def test_remediation_skipped_for_compliant_device(self, manager_with_devices):
        result = manager_with_devices.evaluate_compliance("dev-001", "baseline_windows")
        remediation = manager_with_devices.trigger_remediation(result)
        assert remediation["status"] == "skipped"

    def test_remediation_triggered_for_noncompliant_device(self, manager_with_devices):
        result = manager_with_devices.evaluate_compliance("dev-002", "baseline_windows")
        remediation = manager_with_devices.trigger_remediation(result)
        assert remediation["status"] == "triggered"
        assert len(remediation["actions"]) > 0
        assert result.remediation_triggered is True

    def test_compliance_summary_tracks_results(self, manager_with_devices):
        manager_with_devices.evaluate_compliance("dev-001", "baseline_windows")
        manager_with_devices.evaluate_compliance("dev-002", "baseline_windows")
        summary = manager_with_devices.get_compliance_summary()
        assert summary["total"] == 2
        assert summary["compliant"] == 1
        assert summary["noncompliant"] == 1
        assert summary["compliance_pct"] == 50.0


class TestAppDeployment:
    def test_deploy_app_to_registered_devices(self, manager_with_devices):
        result = manager_with_devices.deploy_application("microsoft_365", ["dev-001", "dev-002"])
        assert result["queued"] == 2
        assert result["failed"] == 0

    def test_deploy_app_to_unknown_device_marks_not_found(self, manager_with_devices):
        result = manager_with_devices.deploy_application("microsoft_365", ["dev-001", "dev-unknown"])
        assert result["queued"] == 1
        assert result["failed"] == 1


class TestAutopilot:
    def test_create_autopilot_profile(self, manager):
        profile = manager.create_autopilot_profile("corporate_standard")
        assert profile["created"] is True
        assert "settings" in profile

    def test_assign_device_to_autopilot_profile(self, manager_with_devices):
        assignment = manager_with_devices.assign_device_to_profile("dev-001", "corporate_standard")
        assert assignment["assignment_status"] == "assigned"
        assert assignment["device_id"] == "dev-001"
