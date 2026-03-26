"""
Tests for SLO Monitoring Engine
14 tests covering SLO definition, error budget tracking, burn rate alerting, and dashboard.
"""
import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from slo_monitoring.slo_engine import SLOEngine, SLODefinition, MANAGED_SERVICE_SLOS


@pytest.fixture
def engine():
    return SLOEngine()


class TestSLODefinition:
    def test_slo_definition_calculates_error_budget(self):
        slo = SLODefinition(name="test", target_pct=99.9, window_days=30)
        # 30 days * 24h * 60min * 0.001 = 43.2 minutes
        assert abs(slo.error_budget_minutes - 43.2) < 0.01

    def test_slo_99_0_calculates_correct_budget(self):
        slo = SLODefinition(name="test", target_pct=99.0, window_days=30)
        # 30 * 24 * 60 * 0.01 = 432 minutes
        assert abs(slo.error_budget_minutes - 432.0) < 0.01

    def test_managed_service_slos_are_preloaded(self, engine):
        assert "endpoint_compliance" in engine._slos
        assert "platform_availability" in engine._slos
        assert "incident_response" in engine._slos
        assert "service_request_fulfilment" in engine._slos

    def test_define_custom_slo(self, engine):
        slo = engine.define_slo("custom_slo", target_pct=95.0, window_days=7)
        assert slo.name == "custom_slo"
        assert slo.target_pct == 95.0
        assert "custom_slo" in engine._slos


class TestSampleRecording:
    def test_record_sample_adds_to_history(self, engine):
        engine.record_sample("platform_availability", good=1000, total=1000)
        assert len(engine._samples["platform_availability"]) == 1

    def test_record_sample_for_unknown_slo_raises_error(self, engine):
        with pytest.raises(ValueError, match="not registered"):
            engine.record_sample("nonexistent_slo", good=100, total=100)

    def test_100_percent_availability_with_no_errors(self, engine):
        for _ in range(10):
            engine.record_sample("platform_availability", good=100, total=100)
        status = engine.get_error_budget_status("platform_availability")
        assert status.current_availability_pct == 100.0
        assert status.error_budget_minutes_consumed == 0.0


class TestErrorBudgetTracking:
    def test_error_budget_consumed_by_downtime(self, engine):
        # Add samples with some downtime
        for _ in range(5):
            engine.record_sample("platform_availability", good=99, total=100, downtime_minutes=1.0)
        status = engine.get_error_budget_status("platform_availability")
        assert status.error_budget_minutes_consumed == 5.0
        assert status.error_budget_minutes_remaining < status.error_budget_minutes_total

    def test_error_budget_remaining_not_negative(self, engine):
        # Massive downtime — budget should floor at 0
        for _ in range(1000):
            engine.record_sample("endpoint_compliance", good=0, total=100, downtime_minutes=10.0)
        status = engine.get_error_budget_status("endpoint_compliance")
        assert status.error_budget_minutes_remaining >= 0.0

    def test_error_budget_pct_remaining_starts_at_100(self, engine):
        engine.record_sample("incident_response", good=100, total=100, downtime_minutes=0.0)
        status = engine.get_error_budget_status("incident_response")
        assert status.error_budget_pct_remaining == 100.0

    def test_availability_pct_calculated_from_good_total_ratio(self, engine):
        engine.record_sample("service_request_fulfilment", good=95, total=100)
        engine.record_sample("service_request_fulfilment", good=90, total=100)
        status = engine.get_error_budget_status("service_request_fulfilment")
        # (95 + 90) / 200 * 100 = 92.5%
        assert status.current_availability_pct == pytest.approx(92.5, abs=0.1)


class TestBurnRateAlerting:
    def test_no_alert_when_no_downtime(self, engine):
        for _ in range(20):
            engine.record_sample("platform_availability", good=100, total=100, downtime_minutes=0)
        status = engine.get_error_budget_status("platform_availability")
        assert status.alert_firing is False
        assert status.alert_severity == "none"

    def test_warning_alert_when_budget_below_10_pct(self, engine):
        slo = engine._slos["platform_availability"]
        # Consume 92% of budget
        downtime = slo.error_budget_minutes * 0.92
        engine.record_sample("platform_availability", good=999, total=1000,
                              downtime_minutes=downtime)
        status = engine.get_error_budget_status("platform_availability")
        assert status.error_budget_pct_remaining < 10.0
        assert status.alert_firing is True

    def test_get_error_budget_for_unknown_slo_raises_error(self, engine):
        with pytest.raises(ValueError, match="not registered"):
            engine.get_error_budget_status("nonexistent")


class TestPlatformDashboard:
    def test_dashboard_returns_all_slos(self, engine):
        for slo_name in engine._slos:
            engine.record_sample(slo_name, good=100, total=100)
        dashboard = engine.get_platform_health_dashboard()
        for slo_name in MANAGED_SERVICE_SLOS:
            assert slo_name in dashboard

    def test_dashboard_marks_healthy_slos_as_healthy(self, engine):
        for slo_name in engine._slos:
            engine.record_sample(slo_name, good=100, total=100)
        dashboard = engine.get_platform_health_dashboard()
        for slo_name in MANAGED_SERVICE_SLOS:
            assert dashboard[slo_name]["health"] == "healthy"
