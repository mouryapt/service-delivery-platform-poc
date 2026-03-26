# Service Delivery Platform POC

A production-ready proof of concept demonstrating Service Delivery Engineer capabilities for Microsoft-centric managed service environments.

## What This Demonstrates

This POC covers the core technical pillars of a Service Delivery Engineer role:

| Module | Capability |
|--------|-----------|
| `intune_automation/` | Microsoft Intune endpoint compliance automation, Autopilot provisioning, app deployment |
| `entra_id/` | Microsoft Entra ID (Azure AD) lifecycle management via Microsoft Graph API |
| `servicenow_itsm/` | ServiceNow ITSM integration — incident auto-creation, SLA tracking, service review reporting |
| `slo_monitoring/` | SLO/SLA platform health monitoring, alerting, error budget management |
| `powershell_automation/` | PowerShell scripts for managed service automation (SCEP/PKI, SASE, remediation) |
| `terraform/` | Azure infrastructure IaC — Log Analytics, Monitor, alert rules |
| `tests/` | 63 pytest tests covering all modules |

## Architecture

```
Managed Service Platform
├── Endpoint Layer
│   ├── Intune — device compliance, Autopilot, app packaging (Win32/MSI/MSIX)
│   ├── Entra ID — identity lifecycle, conditional access, Graph automation
│   └── Defender — endpoint security, threat detection
├── ITSM Layer
│   ├── ServiceNow — incident management, change, service requests
│   └── SLA tracking — response/resolution time monitoring
├── Observability Layer
│   ├── Azure Monitor — platform health metrics and alerting
│   ├── Log Analytics — endpoint compliance, patch posture queries
│   └── SLO engine — error budget, burn rate, multi-window alerts
└── Automation Layer
    ├── PowerShell — Graph API, SCEP/PKCS cert management, remediation
    └── Terraform — Azure Monitor infrastructure as code
```

## Tech Stack

- Python 3.11+ (automation engine, ITSM client, SLO engine)
- Microsoft Graph API (mocked via responses library)
- ServiceNow REST API (mocked)
- Azure Monitor / Log Analytics (simulated)
- PowerShell (scripts — cross-platform compatible)
- Terraform (Azure Monitor + Log Analytics modules)
- pytest 7+ (63 tests)

## Quick Start

```bash
pip install -r requirements.txt
pytest tests/ -v
```

## Test Coverage

```
tests/test_intune_compliance.py       — 12 tests
tests/test_entra_lifecycle.py         — 11 tests
tests/test_servicenow_itsm.py         — 13 tests
tests/test_slo_monitoring.py          — 14 tests
tests/test_powershell_automation.py   —  8 tests
tests/test_terraform_modules.py       —  5 tests
```

Total: **63 tests**

## Author

Mourya Padmanabhuni — [GitHub](https://github.com/mouryapt) | [LinkedIn](https://www.linkedin.com/in/mourya-padmanabhuni/)
