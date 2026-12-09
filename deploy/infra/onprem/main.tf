# Customer OpenTofu Root Module — Sovereign On-Premises / Air-Gapped Utility Cell
# Invokes pinned `integrena-infra//providers/onprem` module on OpenShift / RKE2 / Private K8s.

terraform {
  required_version = ">= 1.8.0"

  required_providers {
    helm = {
      source  = "hashicorp/helm"
      version = ">= 2.16.0, < 3.0.0"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = ">= 2.34.0, < 3.0.0"
    }
  }

  # Configure S3-compatible MinIO / Ceph remote state via `-backend-config=backend.hcl`:
  # backend "s3" {
  #   bucket                      = "integrena-tfstate"
  #   key                         = "utility-cell/<env>/terraform.tfstate"
  #   region                      = "us-east-1"
  #   skip_credentials_validation = true
  #   skip_region_validation      = true
  #   use_path_style              = true
  # }
}

# Wired via KUBECONFIG targeting the pre-existing customer OpenShift / RKE2 / Private K8s cluster.
provider "kubernetes" {}

provider "helm" {}

variable "utility_id" {
  description = "RFC-1123 single-tenant utility identifier."
  type        = string
}

variable "env" {
  description = "Target environment (dev, qa, uat, prod)."
  type        = string
}

variable "cluster_name" {
  description = "Customer private-cloud / bare-metal Kubernetes cluster identifier."
  type        = string
  default     = "utility-onprem-k8s"
}

variable "platform_namespace" {
  description = "Dedicated namespace for CloudNativePG, Strimzi, MinIO, OpenBao, and ESO."
  type        = string
  default     = "integrena-platform"
}

variable "helm_registry_mirror" {
  description = "Air-gapped private OCI Helm registry prefix (e.g., oci://harbor.utility.local/charts)."
  type        = string
  default     = "oci://harbor.utility.local/charts"
}

variable "bootstrap_argocd" {
  description = "Bootstrap Per-Customer In-Cluster Pull-Only Argo CD on the pre-existing cluster."
  type        = bool
  default     = true
}

module "utility_cell_onprem" {
  source = "git::https://github.com/Integrena/integrena-infra.git//providers/onprem?ref=v0.2.0"

  utility_id           = var.utility_id
  env                  = var.env
  cluster_name         = var.cluster_name
  platform_namespace   = var.platform_namespace
  helm_registry_mirror = var.helm_registry_mirror
  bootstrap_argocd     = var.bootstrap_argocd
}

output "cell_endpoints" {
  description = "Standardized cloud-agnostic cell endpoints (`object_store_scheme = s3` via MinIO)."
  value       = module.utility_cell_onprem.cell_endpoints
}

output "secret_store_config" {
  description = "External Secrets Operator backend metadata for OpenBao."
  value       = module.utility_cell_onprem.secret_store_config
}

output "argocd_bootstrap_info" {
  description = "Per-Customer In-Cluster Argo CD deployment status."
  value       = module.utility_cell_onprem.argocd_bootstrap_info
}
