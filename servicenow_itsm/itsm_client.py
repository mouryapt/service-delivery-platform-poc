"""
ServiceNow ITSM Client
Manages incident creation, SLA tracking, service review reporting,
and Azure Monitor alert-to-ticket integration for managed service environments.
"""
from __future__ import annotations
import datetime
import uuid
from dataclasses import dataclass, field
from typing import Optional


PRIORITY_MAP = {
    "P1": {"label": "Critical", "response_sla_minutes": 15, "resolution_sla_hours": 4},
    "P2": {"label": "High", "response_sla_minutes": 60, "resolution_sla_hours": 8},
    "P3": {"label": "Medium", "response_sla_minutes": 240, "resolution_sla_hours": 24},
    "P4": {"label": "Low", "response_sla_minutes": 480, "resolution_sla_hours": 72},
}

INCIDENT_STATES = ["new", "in_progress", "on_hold", "resolved", "closed"]


@dataclass
class ServiceNowIncident:
    number: str
    sys_id: str
    short_description: str
    priority: str
    state: str
    category: str
    assigned_to: Optional[str]
    created_at: str
    updated_at: str
    resolved_at: Optional[str] = None
    close_notes: Optional[str] = None
    response_time_minutes: Optional[float] = None
    resolution_time_hours: Optional[float] = None
    sla_breached: bool = False
    source: str = "manual"  # manual | azure_monitor | intune | entra_id


@dataclass
class SLAResult:
    incident_number: str
    priority: str
    response_sla_target_minutes: int
    resolution_sla_target_hours: int
    response_time_actual_minutes: Optional[float]
    resolution_time_actual_hours: Optional[float]
    response_met: bool
    resolution_met: bool


class ServiceNowITSMClient:
    """ServiceNow ITSM client for managed service incident and SLA management."""

    def __init__(self, instance_url: str, username: str):
        self.instance_url = instance_url
        self.username = username
        self._incidents: dict[str, ServiceNowIncident] = {}
        self._incident_counter = 1000

    def _next_incident_number(self) -> str:
        num = f"INC{self._incident_counter:07d}"
        self._incident_counter += 1
        return num

    def create_incident(self, short_description: str, priority: str,
                        category: str, assigned_to: str | None = None,
                        source: str = "manual") -> ServiceNowIncident:
        """Create a new ServiceNow incident."""
        if priority not in PRIORITY_MAP:
            raise ValueError(f"Invalid priority: {priority}. Must be P1-P4")

        sys_id = str(uuid.uuid4())
        number = self._next_incident_number()
        now = datetime.datetime.utcnow().isoformat()

        incident = ServiceNowIncident(
            number=number,
            sys_id=sys_id,
            short_description=short_description,
            priority=priority,
            state="new",
            category=category,
            assigned_to=assigned_to,
            created_at=now,
            updated_at=now,
            source=source,
        )
        self._incidents[sys_id] = incident
        return incident

    def create_from_azure_alert(self, alert_payload: dict) -> ServiceNowIncident:
        """Auto-create an incident from an Azure Monitor alert webhook payload."""
        severity_to_priority = {
            "Sev0": "P1",
            "Sev1": "P1",
            "Sev2": "P2",
            "Sev3": "P3",
            "Sev4": "P4",
        }
        severity = alert_payload.get("severity", "Sev3")
        priority = severity_to_priority.get(severity, "P3")
        description = (
            f"[Azure Monitor] {alert_payload.get('alertRuleName', 'Unknown Rule')} "
            f"fired on {alert_payload.get('resourceName', 'Unknown Resource')} "
            f"({alert_payload.get('condition', 'condition triggered')})"
        )
        return self.create_incident(
            short_description=description,
            priority=priority,
            category=alert_payload.get("category", "infrastructure"),
            source="azure_monitor",
        )

    def assign_incident(self, sys_id: str, assigned_to: str) -> ServiceNowIncident:
        """Assign an incident to a team member."""
        incident = self._get_incident(sys_id)
        incident.assigned_to = assigned_to
        incident.state = "in_progress"
        incident.updated_at = datetime.datetime.utcnow().isoformat()

        created = datetime.datetime.fromisoformat(incident.created_at)
        now = datetime.datetime.utcnow()
        incident.response_time_minutes = (now - created).total_seconds() / 60
        return incident

    def resolve_incident(self, sys_id: str, close_notes: str) -> ServiceNowIncident:
        """Resolve an incident with closure notes."""
        incident = self._get_incident(sys_id)
        now = datetime.datetime.utcnow()
        incident.state = "resolved"
        incident.resolved_at = now.isoformat()
        incident.close_notes = close_notes
        incident.updated_at = now.isoformat()

        created = datetime.datetime.fromisoformat(incident.created_at)
        incident.resolution_time_hours = (now - created).total_seconds() / 3600

        sla = PRIORITY_MAP[incident.priority]
        if incident.resolution_time_hours > sla["resolution_sla_hours"]:
            incident.sla_breached = True

        return incident

    def check_sla(self, sys_id: str) -> SLAResult:
        """Evaluate SLA compliance for an incident."""
        incident = self._get_incident(sys_id)
        sla = PRIORITY_MAP[incident.priority]

        response_met = (
            incident.response_time_minutes is not None
            and incident.response_time_minutes <= sla["response_sla_minutes"]
        )
        resolution_met = (
            incident.resolution_time_hours is not None
            and incident.resolution_time_hours <= sla["resolution_sla_hours"]
        )

        return SLAResult(
            incident_number=incident.number,
            priority=incident.priority,
            response_sla_target_minutes=sla["response_sla_minutes"],
            resolution_sla_target_hours=sla["resolution_sla_hours"],
            response_time_actual_minutes=incident.response_time_minutes,
            resolution_time_actual_hours=incident.resolution_time_hours,
            response_met=response_met,
            resolution_met=resolution_met,
        )

    def generate_service_review_report(self, period_label: str = "Monthly") -> dict:
        """Generate a service review report summarising incident metrics."""
        incidents = list(self._incidents.values())
        total = len(incidents)

        by_priority: dict[str, int] = {}
        by_category: dict[str, int] = {}
        by_source: dict[str, int] = {}
        breached = 0
        resolved = 0

        for inc in incidents:
            by_priority[inc.priority] = by_priority.get(inc.priority, 0) + 1
            by_category[inc.category] = by_category.get(inc.category, 0) + 1
            by_source[inc.source] = by_source.get(inc.source, 0) + 1
            if inc.sla_breached:
                breached += 1
            if inc.state in ("resolved", "closed"):
                resolved += 1

        resolved_incidents = [i for i in incidents if i.resolution_time_hours is not None]
        avg_resolution = (
            sum(i.resolution_time_hours for i in resolved_incidents) / len(resolved_incidents)
            if resolved_incidents else 0
        )

        return {
            "report_period": period_label,
            "total_incidents": total,
            "resolved": resolved,
            "open": total - resolved,
            "sla_breaches": breached,
            "sla_compliance_pct": round((1 - breached / total) * 100, 1) if total > 0 else 100.0,
            "avg_resolution_hours": round(avg_resolution, 2),
            "by_priority": by_priority,
            "by_category": by_category,
            "by_source": by_source,
            "generated_at": datetime.datetime.utcnow().isoformat(),
        }

    def _get_incident(self, sys_id: str) -> ServiceNowIncident:
        incident = self._incidents.get(sys_id)
        if not incident:
            raise ValueError(f"Incident {sys_id} not found")
        return incident

    def get_open_incidents(self) -> list[ServiceNowIncident]:
        return [i for i in self._incidents.values() if i.state not in ("resolved", "closed")]

    def get_incidents_by_priority(self, priority: str) -> list[ServiceNowIncident]:
        return [i for i in self._incidents.values() if i.priority == priority]
