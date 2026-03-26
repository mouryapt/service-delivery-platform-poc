"""
SLO/SLA Monitoring Engine
Tracks service-level objectives, error budget consumption, burn rate alerting,
and platform health metric evaluation for managed service environments.
"""
from __future__ import annotations
import datetime
import math
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class SLODefinition:
    name: str
    target_pct: float        # e.g. 99.9
    window_days: int         # rolling window e.g. 30
    error_budget_minutes: float = field(init=False)

    def __post_init__(self):
        window_minutes = self.window_days * 24 * 60
        self.error_budget_minutes = window_minutes * (1 - self.target_pct / 100)


@dataclass
class SLOSample:
    timestamp: str
    good_requests: int
    total_requests: int
    downtime_minutes: float = 0.0


@dataclass
class ErrorBudgetStatus:
    slo_name: str
    target_pct: float
    current_availability_pct: float
    error_budget_minutes_total: float
    error_budget_minutes_consumed: float
    error_budget_minutes_remaining: float
    error_budget_pct_remaining: float
    burn_rate_1h: float
    burn_rate_6h: float
    alert_firing: bool
    alert_severity: str  # none | warning | critical


MANAGED_SERVICE_SLOS: dict[str, SLODefinition] = {
    "endpoint_compliance": SLODefinition(
        name="Endpoint Compliance Rate",
        target_pct=99.0,
        window_days=30,
    ),
    "incident_response": SLODefinition(
        name="P2 Incident Response SLA",
        target_pct=98.0,
        window_days=30,
    ),
    "platform_availability": SLODefinition(
        name="Platform Availability",
        target_pct=99.9,
        window_days=30,
    ),
    "service_request_fulfilment": SLODefinition(
        name="Service Request Fulfilment within SLA",
        target_pct=95.0,
        window_days=30,
    ),
}


class SLOEngine:
    """Tracks SLOs and calculates error budgets and burn rates."""

    def __init__(self):
        self._slos: dict[str, SLODefinition] = dict(MANAGED_SERVICE_SLOS)
        self._samples: dict[str, list[SLOSample]] = {name: [] for name in self._slos}

    def define_slo(self, name: str, target_pct: float, window_days: int) -> SLODefinition:
        """Register a custom SLO definition."""
        slo = SLODefinition(name=name, target_pct=target_pct, window_days=window_days)
        self._slos[name] = slo
        self._samples[name] = []
        return slo

    def record_sample(self, slo_name: str, good: int, total: int,
                      downtime_minutes: float = 0.0) -> SLOSample:
        """Record a measurement sample for an SLO."""
        if slo_name not in self._slos:
            raise ValueError(f"SLO '{slo_name}' not registered")
        sample = SLOSample(
            timestamp=datetime.datetime.utcnow().isoformat(),
            good_requests=good,
            total_requests=total,
            downtime_minutes=downtime_minutes,
        )
        self._samples[slo_name].append(sample)
        return sample

    def _calc_availability(self, samples: list[SLOSample]) -> float:
        """Calculate availability percentage from a list of samples."""
        total_good = sum(s.good_requests for s in samples)
        total_all = sum(s.total_requests for s in samples)
        if total_all == 0:
            return 100.0
        return total_good / total_all * 100

    def _calc_downtime_minutes(self, samples: list[SLOSample]) -> float:
        return sum(s.downtime_minutes for s in samples)

    def get_error_budget_status(self, slo_name: str) -> ErrorBudgetStatus:
        """Return current error budget status and burn rate for an SLO."""
        slo = self._slos.get(slo_name)
        if not slo:
            raise ValueError(f"SLO '{slo_name}' not registered")

        samples = self._samples.get(slo_name, [])
        availability = self._calc_availability(samples)
        total_downtime = self._calc_downtime_minutes(samples)

        window_minutes = slo.window_days * 24 * 60
        allowed_downtime = slo.error_budget_minutes
        consumed = min(total_downtime, allowed_downtime)
        remaining = max(allowed_downtime - consumed, 0)
        remaining_pct = remaining / allowed_downtime * 100 if allowed_downtime > 0 else 100.0

        # Burn rate: how fast is the budget being consumed vs sustainable rate
        # Sustainable rate = 1.0 means exactly consuming budget at the expected rate
        elapsed_minutes = len(samples)  # proxy: 1 sample per minute
        if elapsed_minutes > 0 and allowed_downtime > 0:
            # 1h burn rate (last 60 samples)
            last_60 = samples[-60:] if len(samples) >= 60 else samples
            downtime_1h = self._calc_downtime_minutes(last_60)
            budget_per_minute = allowed_downtime / window_minutes
            burn_rate_1h = (downtime_1h / 60) / budget_per_minute if budget_per_minute > 0 else 0.0

            last_360 = samples[-360:] if len(samples) >= 360 else samples
            downtime_6h = self._calc_downtime_minutes(last_360)
            burn_rate_6h = (downtime_6h / 360) / budget_per_minute if budget_per_minute > 0 else 0.0
        else:
            burn_rate_1h = 0.0
            burn_rate_6h = 0.0

        # Alerting: multi-window burn rate alerting (Google SRE Book pattern)
        alert_firing = False
        alert_severity = "none"

        if burn_rate_1h > 14.4 and burn_rate_5m_proxy(samples) > 14.4:
            alert_firing = True
            alert_severity = "critical"
        elif burn_rate_6h > 6.0 and burn_rate_1h > 6.0:
            alert_firing = True
            alert_severity = "warning"
        elif remaining_pct < 10:
            alert_firing = True
            alert_severity = "warning"

        return ErrorBudgetStatus(
            slo_name=slo_name,
            target_pct=slo.target_pct,
            current_availability_pct=round(availability, 4),
            error_budget_minutes_total=round(allowed_downtime, 2),
            error_budget_minutes_consumed=round(consumed, 2),
            error_budget_minutes_remaining=round(remaining, 2),
            error_budget_pct_remaining=round(remaining_pct, 1),
            burn_rate_1h=round(burn_rate_1h, 2),
            burn_rate_6h=round(burn_rate_6h, 2),
            alert_firing=alert_firing,
            alert_severity=alert_severity,
        )

    def get_platform_health_dashboard(self) -> dict:
        """Return a summary of all SLO health statuses."""
        dashboard = {}
        for slo_name in self._slos:
            try:
                status = self.get_error_budget_status(slo_name)
                health = "healthy"
                if status.alert_severity == "critical":
                    health = "critical"
                elif status.alert_severity == "warning":
                    health = "warning"
                elif status.current_availability_pct < status.target_pct:
                    health = "degraded"
                dashboard[slo_name] = {
                    "availability_pct": status.current_availability_pct,
                    "target_pct": status.target_pct,
                    "budget_remaining_pct": status.error_budget_pct_remaining,
                    "health": health,
                    "alert_firing": status.alert_firing,
                    "alert_severity": status.alert_severity,
                }
            except Exception:
                dashboard[slo_name] = {"health": "unknown"}
        return dashboard


def burn_rate_5m_proxy(samples: list[SLOSample]) -> float:
    """Calculate a 5-minute burn rate proxy from the most recent samples."""
    last_5 = samples[-5:] if len(samples) >= 5 else samples
    if not last_5:
        return 0.0
    downtime_5m = sum(s.downtime_minutes for s in last_5)
    return downtime_5m / 5 if downtime_5m > 0 else 0.0
