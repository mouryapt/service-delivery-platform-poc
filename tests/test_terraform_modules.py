"""
Tests for Terraform module configuration validation
5 tests covering Terraform HCL structure and variable validation.
"""
import pytest
import sys
from pathlib import Path


TERRAFORM_DIR = Path(__file__).parent.parent / "terraform"


class TestTerraformFileStructure:
    def test_main_tf_exists(self):
        assert (TERRAFORM_DIR / "main.tf").exists()

    def test_variables_tf_exists(self):
        assert (TERRAFORM_DIR / "variables.tf").exists()

    def test_main_tf_contains_log_analytics_resource(self):
        content = (TERRAFORM_DIR / "main.tf").read_text()
        assert "azurerm_log_analytics_workspace" in content

    def test_main_tf_contains_monitor_action_group(self):
        content = (TERRAFORM_DIR / "main.tf").read_text()
        assert "azurerm_monitor_action_group" in content

    def test_variables_tf_declares_required_variables(self):
        content = (TERRAFORM_DIR / "variables.tf").read_text()
        required_vars = [
            "resource_group_name",
            "location",
            "log_retention_days",
            "servicenow_webhook_url",
        ]
        for var in required_vars:
            assert var in content, f"Variable '{var}' missing from variables.tf"
