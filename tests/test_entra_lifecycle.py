"""
Tests for Entra ID Lifecycle Manager
11 tests covering user onboarding, offboarding, group management, conditional access, and certificates.
"""
import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from entra_id.lifecycle_manager import EntraLifecycleManager


@pytest.fixture
def manager():
    return EntraLifecycleManager(tenant_id="test-tenant", client_id="test-client")


@pytest.fixture
def manager_with_users(manager):
    manager.onboard_user("Alice Smith", "Engineering", "DevOps Engineer",
                         license_skus=["O365_BUSINESS_PREMIUM"])
    manager.onboard_user("Bob Jones", "IT", "Service Delivery Engineer")
    return manager


class TestUserOnboarding:
    def test_onboard_user_creates_record(self, manager):
        user = manager.onboard_user("Alice Smith", "Engineering", "DevOps Engineer")
        assert user.display_name == "Alice Smith"
        assert user.department == "Engineering"
        assert user.account_enabled is True
        assert "@contoso.com" in user.user_principal_name

    def test_onboard_user_assigns_licenses(self, manager):
        user = manager.onboard_user("Alice Smith", "Engineering", "DevOps",
                                     license_skus=["O365_BUSINESS_PREMIUM"])
        assert "O365_BUSINESS_PREMIUM" in user.licenses

    def test_onboard_multiple_users_creates_unique_ids(self, manager):
        u1 = manager.onboard_user("Alice Smith", "Eng", "Engineer")
        u2 = manager.onboard_user("Bob Jones", "IT", "Analyst")
        assert u1.user_id != u2.user_id


class TestUserOffboarding:
    def test_offboard_disables_account(self, manager_with_users):
        user_id = list(manager_with_users._users.keys())[0]
        result = manager_with_users.offboard_user(user_id)
        user = manager_with_users._users[user_id]
        assert user.account_enabled is False
        assert result["account_disabled"] is True

    def test_offboard_removes_group_memberships(self, manager_with_users):
        user_id = list(manager_with_users._users.keys())[0]
        manager_with_users.add_to_group(user_id, "grp-engineering")
        manager_with_users.add_to_group(user_id, "grp-vpn")
        result = manager_with_users.offboard_user(user_id)
        assert len(result["groups_removed"]) == 2

    def test_offboard_unknown_user_raises_value_error(self, manager):
        with pytest.raises(ValueError, match="not found"):
            manager.offboard_user("nonexistent-id")


class TestGroupManagement:
    def test_add_user_to_group(self, manager_with_users):
        user_id = list(manager_with_users._users.keys())[0]
        result = manager_with_users.add_to_group(user_id, "grp-engineering")
        assert result["status"] == "added"
        assert "grp-engineering" in manager_with_users._users[user_id].groups

    def test_remove_user_from_group(self, manager_with_users):
        user_id = list(manager_with_users._users.keys())[0]
        manager_with_users.add_to_group(user_id, "grp-engineering")
        result = manager_with_users.remove_from_group(user_id, "grp-engineering")
        assert result["status"] == "removed"
        assert "grp-engineering" not in manager_with_users._users[user_id].groups


class TestConditionalAccess:
    def test_allow_when_all_conditions_met(self, manager_with_users):
        user_id = list(manager_with_users._users.keys())[0]
        result = manager_with_users.evaluate_conditional_access(
            user_id, "Office365", device_compliant=True, mfa_satisfied=True
        )
        assert result["overall_decision"] == "allow"

    def test_block_when_mfa_not_satisfied(self, manager_with_users):
        user_id = list(manager_with_users._users.keys())[0]
        result = manager_with_users.evaluate_conditional_access(
            user_id, "Office365", device_compliant=True, mfa_satisfied=False
        )
        assert result["overall_decision"] == "block"

    def test_block_when_device_noncompliant_for_office365(self, manager_with_users):
        user_id = list(manager_with_users._users.keys())[0]
        result = manager_with_users.evaluate_conditional_access(
            user_id, "Office365", device_compliant=False, mfa_satisfied=True
        )
        assert result["overall_decision"] == "block"

    def test_block_legacy_authentication(self, manager_with_users):
        user_id = list(manager_with_users._users.keys())[0]
        result = manager_with_users.evaluate_conditional_access(
            user_id, "Office365", device_compliant=True, mfa_satisfied=True,
            using_legacy_auth=True
        )
        assert result["overall_decision"] == "block"


class TestCertificateManagement:
    def test_provision_scep_certificate(self, manager):
        cert = manager.provision_certificate("dev-001", "SCEP", "CN=device001.contoso.com")
        assert cert.cert_type == "SCEP"
        assert cert.revoked is False
        assert len(cert.thumbprint) == 40

    def test_provision_pkcs_certificate(self, manager):
        cert = manager.provision_certificate("dev-002", "PKCS", "CN=user001.contoso.com")
        assert cert.cert_type == "PKCS"
        assert cert.revoked is False

    def test_invalid_cert_type_raises_value_error(self, manager):
        with pytest.raises(ValueError, match="Unsupported cert type"):
            manager.provision_certificate("dev-001", "CNG", "CN=test")
