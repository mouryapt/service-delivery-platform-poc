"""
Microsoft Entra ID (Azure AD) Lifecycle Manager
Manages user and device lifecycle via the Microsoft Graph API:
- User onboarding/offboarding
- Group membership management
- Conditional access policy evaluation
- Certificate-based auth (SCEP/PKCS) provisioning lifecycle
"""
from __future__ import annotations
import datetime
import hashlib
import uuid
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class EntraUser:
    user_id: str
    display_name: str
    user_principal_name: str
    department: str
    job_title: str
    account_enabled: bool = True
    groups: list[str] = field(default_factory=list)
    licenses: list[str] = field(default_factory=list)
    mfa_registered: bool = False
    created_at: str = field(default_factory=lambda: datetime.datetime.utcnow().isoformat())
    last_modified: str = field(default_factory=lambda: datetime.datetime.utcnow().isoformat())


@dataclass
class CertificateRecord:
    cert_id: str
    device_id: str
    cert_type: str  # SCEP | PKCS
    subject: str
    issued_at: str
    expires_at: str
    thumbprint: str
    revoked: bool = False


CONDITIONAL_ACCESS_POLICIES = {
    "require_mfa_all_users": {
        "id": "ca-001",
        "name": "Require MFA for All Users",
        "state": "enabled",
        "conditions": {
            "users": {"include": "All"},
            "applications": {"include": "All"},
            "locations": {"exclude": ["trusted_locations"]},
        },
        "grant_controls": {"operator": "AND", "built_in_controls": ["mfa"]},
    },
    "block_legacy_auth": {
        "id": "ca-002",
        "name": "Block Legacy Authentication",
        "state": "enabled",
        "conditions": {
            "client_app_types": ["exchangeActiveSync", "other"],
        },
        "grant_controls": {"operator": "OR", "built_in_controls": ["block"]},
    },
    "compliant_device_required": {
        "id": "ca-003",
        "name": "Require Compliant Device",
        "state": "enabled",
        "conditions": {
            "users": {"include": "All"},
            "applications": {"include": ["Office365"]},
        },
        "grant_controls": {"operator": "OR", "built_in_controls": ["compliantDevice"]},
    },
}


class EntraLifecycleManager:
    """Manages Entra ID user and device lifecycle via Microsoft Graph."""

    def __init__(self, tenant_id: str, client_id: str):
        self.tenant_id = tenant_id
        self.client_id = client_id
        self._users: dict[str, EntraUser] = {}
        self._groups: dict[str, list[str]] = {}  # group_id -> [user_ids]
        self._certificates: list[CertificateRecord] = []

    def onboard_user(self, display_name: str, department: str, job_title: str,
                     license_skus: list[str] | None = None) -> EntraUser:
        """Provision a new Entra ID user with standard onboarding workflow."""
        user_id = str(uuid.uuid4())
        username_base = display_name.lower().replace(" ", ".")
        upn = f"{username_base}@contoso.com"
        user = EntraUser(
            user_id=user_id,
            display_name=display_name,
            user_principal_name=upn,
            department=department,
            job_title=job_title,
            licenses=license_skus or [],
        )
        self._users[user_id] = user
        return user

    def offboard_user(self, user_id: str) -> dict:
        """Disable user, revoke sessions, remove group memberships."""
        user = self._users.get(user_id)
        if not user:
            raise ValueError(f"User {user_id} not found")

        user.account_enabled = False
        user.last_modified = datetime.datetime.utcnow().isoformat()

        removed_groups = list(user.groups)
        for group_id in removed_groups:
            self.remove_from_group(user_id, group_id)

        revoked_certs = self._revoke_user_certificates(user_id)

        return {
            "user_id": user_id,
            "upn": user.user_principal_name,
            "account_disabled": True,
            "groups_removed": removed_groups,
            "certificates_revoked": revoked_certs,
            "offboarded_at": datetime.datetime.utcnow().isoformat(),
        }

    def _revoke_user_certificates(self, device_id: str) -> int:
        count = 0
        for cert in self._certificates:
            if cert.device_id == device_id and not cert.revoked:
                cert.revoked = True
                count += 1
        return count

    def add_to_group(self, user_id: str, group_id: str) -> dict:
        """Add a user to an Entra ID group."""
        user = self._users.get(user_id)
        if not user:
            raise ValueError(f"User {user_id} not found")
        if group_id not in self._groups:
            self._groups[group_id] = []
        if user_id not in self._groups[group_id]:
            self._groups[group_id].append(user_id)
        if group_id not in user.groups:
            user.groups.append(group_id)
        return {"user_id": user_id, "group_id": group_id, "status": "added"}

    def remove_from_group(self, user_id: str, group_id: str) -> dict:
        """Remove a user from an Entra ID group."""
        if group_id in self._groups and user_id in self._groups[group_id]:
            self._groups[group_id].remove(user_id)
        user = self._users.get(user_id)
        if user and group_id in user.groups:
            user.groups.remove(group_id)
        return {"user_id": user_id, "group_id": group_id, "status": "removed"}

    def evaluate_conditional_access(self, user_id: str, app_id: str,
                                     device_compliant: bool, mfa_satisfied: bool,
                                     using_legacy_auth: bool = False) -> dict:
        """Evaluate Conditional Access policies for a sign-in attempt."""
        user = self._users.get(user_id)
        if not user:
            raise ValueError(f"User {user_id} not found")

        evaluation_results = []
        overall_decision = "allow"

        if using_legacy_auth:
            evaluation_results.append({
                "policy": "block_legacy_auth",
                "decision": "block",
                "reason": "Legacy authentication protocol detected",
            })
            overall_decision = "block"

        if not mfa_satisfied:
            evaluation_results.append({
                "policy": "require_mfa_all_users",
                "decision": "block",
                "reason": "MFA not satisfied",
            })
            overall_decision = "block"

        if app_id == "Office365" and not device_compliant:
            evaluation_results.append({
                "policy": "compliant_device_required",
                "decision": "block",
                "reason": "Device is not compliant with Intune policies",
            })
            overall_decision = "block"

        if overall_decision == "allow":
            evaluation_results.append({
                "policy": "all_policies",
                "decision": "allow",
                "reason": "All conditions satisfied",
            })

        return {
            "user_id": user_id,
            "app_id": app_id,
            "overall_decision": overall_decision,
            "policy_evaluations": evaluation_results,
            "evaluated_at": datetime.datetime.utcnow().isoformat(),
        }

    def provision_certificate(self, device_id: str, cert_type: str,
                               subject: str, validity_days: int = 365) -> CertificateRecord:
        """Provision a SCEP or PKCS certificate for a device."""
        if cert_type not in ("SCEP", "PKCS"):
            raise ValueError(f"Unsupported cert type: {cert_type}. Must be SCEP or PKCS")

        issued = datetime.datetime.utcnow()
        expires = issued + datetime.timedelta(days=validity_days)
        thumbprint = hashlib.sha1(f"{device_id}{subject}{issued.isoformat()}".encode()).hexdigest().upper()

        cert = CertificateRecord(
            cert_id=str(uuid.uuid4()),
            device_id=device_id,
            cert_type=cert_type,
            subject=subject,
            issued_at=issued.isoformat(),
            expires_at=expires.isoformat(),
            thumbprint=thumbprint,
        )
        self._certificates.append(cert)
        return cert

    def get_expiring_certificates(self, within_days: int = 30) -> list[CertificateRecord]:
        """Return certificates expiring within the specified number of days."""
        threshold = datetime.datetime.utcnow() + datetime.timedelta(days=within_days)
        return [
            c for c in self._certificates
            if not c.revoked
            and datetime.datetime.fromisoformat(c.expires_at) <= threshold
        ]

    def get_user_summary(self) -> dict:
        """Return user account summary statistics."""
        total = len(self._users)
        enabled = sum(1 for u in self._users.values() if u.account_enabled)
        mfa_reg = sum(1 for u in self._users.values() if u.mfa_registered)
        return {
            "total_users": total,
            "enabled": enabled,
            "disabled": total - enabled,
            "mfa_registered": mfa_reg,
            "mfa_coverage_pct": round(mfa_reg / total * 100, 1) if total > 0 else 0.0,
        }
