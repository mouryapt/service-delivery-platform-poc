terraform {
  required_version = ">= 1.5.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.80"
    }
  }
}

provider "azurerm" {
  features {}
}

# Resource Group
resource "azurerm_resource_group" "service_delivery" {
  name     = var.resource_group_name
  location = var.location
  tags     = var.tags
}

# Log Analytics Workspace
resource "azurerm_log_analytics_workspace" "main" {
  name                = "${var.prefix}-log-analytics"
  location            = azurerm_resource_group.service_delivery.location
  resource_group_name = azurerm_resource_group.service_delivery.name
  sku                 = "PerGB2018"
  retention_in_days   = var.log_retention_days
  tags                = var.tags
}

# Azure Monitor Action Group — ServiceNow integration
resource "azurerm_monitor_action_group" "servicenow" {
  name                = "${var.prefix}-ag-servicenow"
  resource_group_name = azurerm_resource_group.service_delivery.name
  short_name          = "snow-itsm"

  webhook_receiver {
    name                    = "servicenow-webhook"
    service_uri             = var.servicenow_webhook_url
    use_common_alert_schema = true
  }

  tags = var.tags
}

# Platform Availability Alert
resource "azurerm_monitor_metric_alert" "platform_availability" {
  name                = "${var.prefix}-alert-availability"
  resource_group_name = azurerm_resource_group.service_delivery.name
  scopes              = [azurerm_log_analytics_workspace.main.id]
  description         = "Alert when platform availability drops below SLO target"
  severity            = 1
  frequency           = "PT5M"
  window_size         = "PT15M"

  criteria {
    metric_namespace = "microsoft.operationalinsights/workspaces"
    metric_name      = "Heartbeat"
    aggregation      = "Count"
    operator         = "LessThan"
    threshold        = var.heartbeat_threshold
  }

  action {
    action_group_id = azurerm_monitor_action_group.servicenow.id
  }

  tags = var.tags
}

# Intune Compliance Dashboard — Log Analytics Query
resource "azurerm_log_analytics_saved_search" "endpoint_compliance" {
  name                       = "EndpointComplianceReport"
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id
  category                   = "Service Delivery"
  display_name               = "Endpoint Compliance Status"
  query                      = <<-EOQ
    IntuneDevices
    | where TimeGenerated > ago(24h)
    | summarize
        TotalDevices = count(),
        CompliantDevices = countif(ComplianceState == "Compliant"),
        NonCompliantDevices = countif(ComplianceState == "NonCompliant")
        by bin(TimeGenerated, 1h)
    | extend CompliancePct = round(toreal(CompliantDevices) / TotalDevices * 100, 1)
    | order by TimeGenerated desc
  EOQ
}
