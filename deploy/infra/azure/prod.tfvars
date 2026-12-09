utility_id          = "reference-sandbox"
env                 = "prod"
location            = "eastus2"
vnet_cidr           = "10.50.0.0/16"
worm_retention_days = 2555
# Two-stage safety: keep false on Day-0 AKS creation; run Stage 2 with `-var="bootstrap_argocd=true"`.
bootstrap_argocd = false
# postgres_admin_password is NEVER stored here — supply via TF_VAR_postgres_admin_password from Vault/Key Vault.
