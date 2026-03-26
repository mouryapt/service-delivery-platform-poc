variable "resource_group_name" {
  description = "Name of the Azure resource group"
  type        = string
  default     = "rg-service-delivery-platform"
}

variable "location" {
  description = "Azure region"
  type        = string
  default     = "uksouth"
}

variable "prefix" {
  description = "Resource naming prefix"
  type        = string
  default     = "sdp"
}

variable "log_retention_days" {
  description = "Log Analytics workspace retention in days"
  type        = number
  default     = 90
}

variable "servicenow_webhook_url" {
  description = "ServiceNow webhook URL for Azure Monitor alert integration"
  type        = string
  sensitive   = true
}

variable "heartbeat_threshold" {
  description = "Minimum heartbeat count threshold for availability alert"
  type        = number
  default     = 1
}

variable "tags" {
  description = "Tags to apply to all resources"
  type        = map(string)
  default = {
    Project     = "service-delivery-platform"
    Environment = "production"
    ManagedBy   = "terraform"
  }
}
