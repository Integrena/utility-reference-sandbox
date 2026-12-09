utility_id          = "reference-sandbox"
env                 = "prod"
aws_region          = "us-east-1"
vpc_cidr            = "10.40.0.0/16"
availability_zones  = ["us-east-1a", "us-east-1b", "us-east-1c"]
cell_namespace      = "integrena-prod"
cell_release_name   = "integrena-cell-prod"
worm_retention_days = 2555
# Two-stage safety: keep false on Day-0 cluster creation; run Stage 2 with `-var="bootstrap_argocd=true"`.
bootstrap_argocd = false
