# Customer OpenTofu Root Module — Azure Managed BYOC Single-Tenant Utility Cell
# Invokes pinned `integrena-infra//providers/azure` module inside the customer's Azure subscription.

terraform {
  required_version = ">= 1.8.0"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 4.14.0, < 5.0.0"
    }
    helm = {
      source  = "hashicorp/helm"
      version = ">= 2.16.0, < 3.0.0"
    }
  }

  # Configure remote encrypted Azure Storage state via `-backend-config=backend.hcl`:
  # backend "azurerm" {
  #   resource_group_name  = "rg-integrena-tfstate"
  #   storage_account_name = "stintegrenatfstate"
  #   container_name       = "tfstate"
  #   key                  = "utility-cell/<env>/terraform.tfstate"
  # }
}

provider "azurerm" {
  features {
    key_vault {
      purge_soft_delete_on_destroy    = false
      recover_soft_deleted_key_vaults = true
    }
  }
}

# Wired via KUBECONFIG / `az aks get-credentials` during Stage 2 (`-var="bootstrap_argocd=true"`).
provider "helm" {}

variable "utility_id" {
  description = "RFC-1123 single-tenant utility identifier (<= 26 chars for Azure naming)."
  type        = string
}

variable "env" {
  description = "Target environment (dev, qa, uat, prod)."
  type        = string
}

variable "location" {
  description = "Target Azure region inside the customer subscription."
  type        = string
}

variable "vnet_cidr" {
  description = "Private VNet CIDR block for the isolated Utility Cell."
  type        = string
  default     = "10.50.0.0/16"
}

variable "postgres_admin_password" {
  description = "Initial PostgreSQL admin password injected via TF_VAR_postgres_admin_password (NEVER committed)."
  type        = string
  sensitive   = true
}

variable "worm_retention_days" {
  description = "Immutable Azure Blob WORM retention period in days."
  type        = number
  default     = 2555
}

variable "bootstrap_argocd" {
  description = "Stage-2 toggle: keep false on Day-0 AKS creation, then apply with true after kubeconfig is configured."
  type        = bool
  default     = false
}

module "utility_cell_azure" {
  source = "git::https://github.com/Integrena/integrena-infra.git//providers/azure?ref=v0.2.0"

  utility_id              = var.utility_id
  env                     = var.env
  location                = var.location
  vnet_cidr               = var.vnet_cidr
  postgres_admin_password = var.postgres_admin_password
  worm_retention_days     = var.worm_retention_days
  bootstrap_argocd        = var.bootstrap_argocd
}

output "cell_endpoints" {
  description = "Standardized cloud-agnostic cell endpoints (`object_store_scheme = azblob`)."
  value       = module.utility_cell_azure.cell_endpoints
}

output "secret_store_config" {
  description = "External Secrets Operator backend metadata for Azure Key Vault."
  value       = module.utility_cell_azure.secret_store_config
}

output "argocd_bootstrap_info" {
  description = "Per-Customer In-Cluster Argo CD deployment status."
  value       = module.utility_cell_azure.argocd_bootstrap_info
}
