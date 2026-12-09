utility_id          = "reference-sandbox"
env                 = "dev"
aws_region          = "us-east-1"
vpc_cidr            = "10.40.0.0/16"
availability_zones  = ["us-east-1a", "us-east-1b"]
cell_namespace      = "integrena-dev"
cell_release_name   = "integrena-cell-dev"
worm_retention_days = 90
# Two-stage safety: keep false on Day-0 cluster creation; run Stage 2 with `-var="bootstrap_argocd=true"`.
bootstrap_argocd = false
