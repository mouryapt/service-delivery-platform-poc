"""
Tests for ServiceNow ITSM Client
13 tests covering incident creation, SLA evaluation, Azure alert integration, and service review reports.
"""
import pytest
import time
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from servicenow_itsm.itsm_client import ServiceNowITSMClient, PRIORITY_MAP


@pytest.fixture
def client():
    return ServiceNowITSMClient(
        instance_url="https://contoso.service-now.com",
        username="api_user"
    )


class TestIncidentCreation:
    def test_create_incident_returns_record(self, client):
        inc = client.create_incident(
            short_description="Endpoint compliance drift detected",
            priority="P2",
            category="endpoint_management",
        )
        assert inc.number.startswith("INC")
        assert inc.priority == "P2"
        assert inc.state == "new"
        assert inc.category == "endpoint_management"

    def test_create_incident_with_invalid_priority_raises_error(self, client):
        with pytest.raises(ValueError, match="Invalid priority"):
            client.create_incident("test", "P99", "infra")

    def test_incident_numbers_are_sequential_and_unique(self, client):
        inc1 = client.create_incident("Issue 1", "P3", "network")
        inc2 = client.create_incident("Issue 2", "P3", "network")
        assert inc1.number != inc2.number

    def test_create_from_azure_alert_sev0_maps_to_p1(self, client):
        alert = {
            "severity": "Sev0",
            "alertRuleName": "Platform Availability",
            "resourceName": "log-analytics-workspace",
            "condition": "Heartbeat < 1",
            "category": "infrastructure",
        }
        inc = client.create_from_azure_alert(alert)
        assert inc.priority == "P1"
        assert inc.source == "azure_monitor"
        assert "Azure Monitor" in inc.short_description

    def test_create_from_azure_alert_sev3_maps_to_p3(self, client):
        alert = {
            "severity": "Sev3",
            "alertRuleName": "CPU High",
            "resourceName": "vm-prod-01",
            "condition": "CPU > 90%",
        }
        inc = client.create_from_azure_alert(alert)
        assert inc.priority == "P3"


class TestIncidentWorkflow:
    def test_assign_incident_changes_state_to_in_progress(self, client):
        inc = client.create_incident("Intune sync failing", "P2", "endpoint_management")
        updated = client.assign_incident(inc.sys_id, "engineer.alice")
        assert updated.state == "in_progress"
        assert updated.assigned_to == "engineer.alice"
        assert updated.response_time_minutes is not None

    def test_resolve_incident_records_resolution_time(self, client):
        inc = client.create_incident("Entra ID group policy failure", "P3", "identity")
        client.assign_incident(inc.sys_id, "engineer.bob")
        resolved = client.resolve_incident(inc.sys_id, "Re-applied Entra ID conditional access policy")
        assert resolved.state == "resolved"
        assert resolved.resolved_at is not None
        assert resolved.resolution_time_hours is not None
        assert resolved.close_notes is not None

    def test_resolve_nonexistent_incident_raises_error(self, client):
        with pytest.raises(ValueError, match="not found"):
            client.resolve_incident("nonexistent-sys-id", "notes")


class TestSLAEvaluation:
    def test_sla_check_response_met_when_fast_assignment(self, client):
        inc = client.create_incident("Network connectivity issue", "P3", "network")
        client.assign_incident(inc.sys_id, "engineer.charlie")
        sla = client.check_sla(inc.sys_id)
        # P3 response SLA is 240 minutes — should easily pass in a test
        assert sla.response_met is True

    def test_sla_result_has_correct_priority_targets(self, client):
        inc = client.create_incident("Critical platform outage", "P1", "infrastructure")
        sla = client.check_sla(inc.sys_id)
        assert sla.response_sla_target_minutes == PRIORITY_MAP["P1"]["response_sla_minutes"]
        assert sla.resolution_sla_target_hours == PRIORITY_MAP["P1"]["resolution_sla_hours"]

    def test_open_incidents_excludes_resolved(self, client):
        inc1 = client.create_incident("Issue 1", "P3", "network")
        inc2 = client.create_incident("Issue 2", "P4", "endpoint_management")
        client.assign_incident(inc1.sys_id, "engineer.alice")
        client.resolve_incident(inc1.sys_id, "Fixed")
        open_incidents = client.get_open_incidents()
        numbers = [i.number for i in open_incidents]
        assert inc1.number not in numbers
        assert inc2.number in numbers


class TestServiceReviewReport:
    def test_service_review_report_includes_all_metrics(self, client):
        for i in range(3):
            inc = client.create_incident(f"Issue {i}", "P3", "network")
            client.assign_incident(inc.sys_id, "engineer.alice")
            client.resolve_incident(inc.sys_id, f"Fixed {i}")

        report = client.generate_service_review_report("March 2026")
        assert report["total_incidents"] == 3
        assert report["resolved"] == 3
        assert "sla_compliance_pct" in report
        assert "avg_resolution_hours" in report
        assert "by_priority" in report
        assert "by_category" in report

    def test_service_review_report_tracks_azure_monitor_source(self, client):
        alert = {"severity": "Sev2", "alertRuleName": "Availability Alert",
                  "resourceName": "platform", "condition": "down"}
        client.create_from_azure_alert(alert)
        report = client.generate_service_review_report()
        assert report["by_source"].get("azure_monitor", 0) >= 1

    def test_get_incidents_by_priority_filter(self, client):
        client.create_incident("P1 issue", "P1", "infrastructure")
        client.create_incident("P3 issue", "P3", "network")
        client.create_incident("Another P1", "P1", "endpoint_management")
        p1_incidents = client.get_incidents_by_priority("P1")
        assert len(p1_incidents) == 2
