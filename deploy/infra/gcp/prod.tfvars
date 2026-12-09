project_id             = "utility-reference-sandbox-prod"
utility_id             = "reference-sandbox"
env                    = "prod"
region                 = "us-central1"
cell_namespace         = "integrena-prod"
cell_release_name      = "integrena-cell-prod"
worm_retention_seconds = 220752000
# Two-stage safety: keep false on Day-0 GKE creation; run Stage 2 with `-var="bootstrap_argocd=true"`.
bootstrap_argocd = false
