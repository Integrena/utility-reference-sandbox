# Customer OpenTofu Root Module — AWS Managed BYOC Single-Tenant Utility Cell
# Invokes pinned `integrena-infra//providers/aws` module inside the customer's AWS account.

terraform {
  required_version = ">= 1.8.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80.0, < 6.0.0"
    }
    helm = {
      source  = "hashicorp/helm"
      version = ">= 2.16.0, < 3.0.0"
    }
    tls = {
      source  = "hashicorp/tls"
      version = ">= 4.0.0, < 5.0.0"
    }
  }

  # Configure remote encrypted S3 state inside the customer's AWS account via `-backend-config=backend.hcl`:
  # backend "s3" {
  #   bucket       = "integrena-tfstate-<customer>"
  #   key          = "utility-cell/<env>/terraform.tfstate"
  #   region       = "us-east-1"
  #   encrypt      = true
  #   use_lockfile = true
  # }
}

provider "aws" {
  region = var.aws_region
}

# Wired via KUBECONFIG / `aws eks update-kubeconfig` during Stage 2 (`-var="bootstrap_argocd=true"`).
provider "helm" {}

variable "utility_id" {
  description = "RFC-1123 single-tenant utility identifier."
  type        = string
}

variable "env" {
  description = "Target environment (dev, qa, uat, prod)."
  type        = string
}

variable "aws_region" {
  description = "Target AWS region inside the customer account."
  type        = string
}

variable "vpc_cidr" {
  description = "Private VPC CIDR block for the isolated Utility Cell."
  type        = string
  default     = "10.40.0.0/16"
}

variable "availability_zones" {
  description = "At least two Availability Zones for HA EKS, RDS Multi-AZ, and MSK."
  type        = list(string)
}

variable "cell_namespace" {
  description = "Kubernetes namespace hosting the Utility Cell workloads."
  type        = string
}

variable "cell_release_name" {
  description = "Helm release name matching Argo CD ApplicationSet releaseName."
  type        = string
}

variable "worm_retention_days" {
  description = "S3 Object Lock WORM retention period in days."
  type        = number
  default     = 2555
}

variable "bootstrap_argocd" {
  description = "Stage-2 toggle: keep false on Day-0 EKS creation, then apply with true after kubeconfig is configured."
  type        = bool
  default     = false
}

module "utility_cell_aws" {
  source = "git::https://github.com/Integrena/integrena-infra.git//providers/aws?ref=v0.2.0"

  utility_id          = var.utility_id
  env                 = var.env
  aws_region          = var.aws_region
  vpc_cidr            = var.vpc_cidr
  availability_zones  = var.availability_zones
  cell_namespace      = var.cell_namespace
  cell_release_name   = var.cell_release_name
  worm_retention_days = var.worm_retention_days
  bootstrap_argocd    = var.bootstrap_argocd
}

output "cell_endpoints" {
  description = "Standardized cloud-agnostic cell endpoints to wire into deploy/helm/values-<env>.yaml."
  value       = module.utility_cell_aws.cell_endpoints
}

output "secret_store_config" {
  description = "External Secrets Operator backend metadata for AWS Secrets Manager."
  value       = module.utility_cell_aws.secret_store_config
}

output "irsa_role_arns" {
  description = "Least-privilege AWS IRSA role ARNs for serviceAccounts.*.annotations."
  value       = module.utility_cell_aws.irsa_role_arns
}

output "network_routing" {
  description = "Private VPC routing hooks for customer Transit Gateway and S3 VPC Endpoint."
  value       = module.utility_cell_aws.network_routing
}

output "argocd_bootstrap_info" {
  description = "Per-Customer In-Cluster Argo CD deployment status."
  value       = module.utility_cell_aws.argocd_bootstrap_info
}
