# Customer OpenTofu Root Module — GCP Managed BYOC Single-Tenant Utility Cell
# Invokes pinned `integrena-infra//providers/gcp` module inside the customer's GCP project.

terraform {
  required_version = ">= 1.8.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 6.14.0, < 7.0.0"
    }
    helm = {
      source  = "hashicorp/helm"
      version = ">= 2.16.0, < 3.0.0"
    }
  }

  # Configure remote encrypted GCS state via `-backend-config=backend.hcl`:
  # backend "gcs" {
  #   bucket = "integrena-tfstate-<customer>"
  #   prefix = "utility-cell/<env>"
  # }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

# Wired via KUBECONFIG / `gcloud container clusters get-credentials` during Stage 2 (`-var="bootstrap_argocd=true"`).
provider "helm" {}

variable "project_id" {
  description = "Customer GCP Project ID hosting the isolated Utility Cell."
  type        = string
}

variable "utility_id" {
  description = "RFC-1123 single-tenant utility identifier."
  type        = string
}

variable "env" {
  description = "Target environment (dev, qa, uat, prod)."
  type        = string
}

variable "region" {
  description = "Target GCP region inside the customer project."
  type        = string
}

variable "cell_namespace" {
  description = "Kubernetes namespace hosting the Utility Cell workloads."
  type        = string
}

variable "cell_release_name" {
  description = "Helm release name matching Argo CD ApplicationSet releaseName."
  type        = string
}

variable "worm_retention_seconds" {
  description = "GCS Bucket Lock retention duration in seconds."
  type        = number
  default     = 220752000
}

variable "bootstrap_argocd" {
  description = "Stage-2 toggle: keep false on Day-0 GKE creation, then apply with true after kubeconfig is configured."
  type        = bool
  default     = false
}

module "utility_cell_gcp" {
  source = "git::https://github.com/Integrena/integrena-infra.git//providers/gcp?ref=v0.2.0"

  project_id             = var.project_id
  utility_id             = var.utility_id
  env                    = var.env
  region                 = var.region
  cell_namespace         = var.cell_namespace
  cell_release_name      = var.cell_release_name
  worm_retention_seconds = var.worm_retention_seconds
  bootstrap_argocd       = var.bootstrap_argocd
}

output "cell_endpoints" {
  description = "Standardized cloud-agnostic cell endpoints (`object_store_scheme = gcs`)."
  value       = module.utility_cell_gcp.cell_endpoints
}

output "secret_store_config" {
  description = "External Secrets Operator backend metadata for GCP Secret Manager."
  value       = module.utility_cell_gcp.secret_store_config
}

output "workload_identity_service_accounts" {
  description = "Least-privilege GCP Workload Identity service account emails."
  value       = module.utility_cell_gcp.workload_identity_service_accounts
}

output "argocd_bootstrap_info" {
  description = "Per-Customer In-Cluster Argo CD deployment status."
  value       = module.utility_cell_gcp.argocd_bootstrap_info
}
