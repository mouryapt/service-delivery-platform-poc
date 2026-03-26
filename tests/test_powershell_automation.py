"""
Tests for PowerShell Automation Engine
8 tests covering script generation, rendering, and validation.
"""
import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from powershell_automation.ps_automation import PowerShellAutomationEngine, PowerShellScript


@pytest.fixture
def engine():
    return PowerShellAutomationEngine()


class TestScriptGeneration:
    def test_generate_onboard_script(self, engine):
        script = engine.generate_graph_user_lifecycle_script("onboard")
        assert "onboard" in script.name.lower()
        assert "Microsoft.Graph" in script.requires_modules
        assert len(script.parameters) > 0

    def test_generate_offboard_script(self, engine):
        script = engine.generate_graph_user_lifecycle_script("offboard")
        assert "offboard" in script.name.lower()
        assert "Microsoft.Graph" in script.requires_modules

    def test_invalid_action_raises_value_error(self, engine):
        with pytest.raises(ValueError, match="Action must be"):
            engine.generate_graph_user_lifecycle_script("delete")

    def test_generate_scep_renewal_script(self, engine):
        script = engine.generate_scep_certificate_renewal_script()
        assert "SCEP" in script.name
        assert "Microsoft.Graph" in script.requires_modules
        rendered = script.render()
        assert "ExpiryDaysThreshold" in rendered

    def test_generate_compliance_remediation_script(self, engine):
        script = engine.generate_intune_compliance_remediation_script()
        assert "Remediation" in script.name or "Compliance" in script.name
        rendered = script.render()
        assert "BitLocker" in rendered
        assert "Defender" in rendered


class TestScriptValidation:
    def test_valid_script_passes_validation(self, engine):
        script = engine.generate_graph_user_lifecycle_script("onboard")
        validation = engine.validate_script(script)
        assert validation["valid"] is True
        assert len(validation["issues"]) == 0
        assert validation["has_logging"] is True

    def test_script_with_plaintext_password_flagged(self, engine):
        bad_script = PowerShellScript(
            name="bad.ps1",
            purpose="test",
            parameters=[],
            body='$password = "SuperSecret123"',
        )
        validation = engine.validate_script(bad_script)
        assert any("plaintext" in issue.lower() or "password" in issue.lower()
                   for issue in validation["issues"])

    def test_validate_script_returns_module_list(self, engine):
        script = engine.generate_graph_user_lifecycle_script("onboard")
        validation = engine.validate_script(script)
        assert "Microsoft.Graph" in validation["modules_required"]

