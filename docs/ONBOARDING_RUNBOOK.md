# Managed BYOC Utility Cell Onboarding & Operations Runbook

This runbook guides Integrena Infrastructure Engineers through onboarding and operating a Single-Tenant Utility Cell (`utility-<customer>`) inside a customer's AWS, Azure, GCP, or Air-Gapped On-Premises environment using the **Managed BYOC GOLD Standard**.

---

## Architecture Principles

1. **Zero Custom Customer Images**: Every standard utility cell consumes the immutable, Cosign-signed universal OCI images built by `integrena-core` (`integrena-api`, `integrena-web`, `integrena-runtime`) via the universal OCI Helm chart (`oci://ghcr.io/integrena/charts/integrena-cell`).
2. **Zero Secrets in Git**: This repository contains strictly declarative non-secret config, Helm value overlays, Argo CD GitOps definitions, and OpenTofu composition stubs. All secrets reside exclusively in customer KMS/Vault and are synchronized via External Secrets Operator (ESO).
3. **Per-Customer Pull-Only Argo CD**: Each customer cluster runs an isolated, pull-only Argo CD instance inside its private VPC — zero inbound Kubernetes API ports and zero cross-customer blast radius.
4. **Human-Gated Promotion**: `dev` auto-syncs from `development`; `qa` and `prod` require live Argo CD UI Diff inspection and explicit Sync click.

---

## Day 0: Instantiate a New Customer Repository

1. Create a new private repository `Integrena/utility-<customer>` from `utility-reference-sandbox`.
2. Resolve and verify Cosign-signed production digests from the target `integrena-core` release:

```bash
cosign verify ghcr.io/integrena/integrena-api:0.2.0 --certificate-identity-regexp "https://github.com/Integrena/integrena-core/.*" --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
API_DIGEST=$(crane digest ghcr.io/integrena/integrena-api:0.2.0)
WEB_DIGEST=$(crane digest ghcr.io/integrena/integrena-web:0.2.0)
RUNTIME_DIGEST=$(crane digest ghcr.io/integrena/integrena-runtime:0.2.0)
```

3. Run the automated bootstrapper with verified production digests (placeholder digests are automatically blocked by `certify` for non-template customer repos!):

```bash
uv sync --frozen --dev
uv run python -m utility_sandbox.bootstrap \
  --utility-id acme-power \
  --org-unit-id opco_acme \
  --org-name "Acme Electric Utility" \
  --domain acme.internal \
  --git-repo-url https://github.com/Integrena/utility-acme-power.git \
  --api-digest "${API_DIGEST}" \
  --web-digest "${WEB_DIGEST}" \
  --runtime-digest "${RUNTIME_DIGEST}"
```

4. Verify all 11 release-certification gates pass (and keep `values-base.yaml` synced whenever you edit `config/authz-manifest.json` — `config/authz-manifest.json` is the Single Source of Truth):

```bash
uv run python -m utility_sandbox.certify --repo-root . --sync-authz --output-json certification-report.json
```

### Runtime Config Delivery (`integrena-cell` v0.2.0 vs. v0.3.0)

- `config/authz-manifest.json` is synced via `--sync-authz` into `deploy/helm/values-base.yaml` and mounted natively at `/etc/integrena/authz/manifest.json` by `integrena-cell` v0.2.0.
- `config/connectors-manifest.json` (`INTEGRENA_CONNECTORS_MANIFEST_PATH`) and `config/web-runtime-config.json` (`/usr/share/nginx/html/config.json`) are schema-certified 1:1 with `integrena-core` Phase 5C and delivered via `integrena-cell` v0.3.0 ConfigMap mounts (or companion Kustomize ConfigMap patches on v0.2.0).

---

## Day 1: Provision Stateful Cloud Infrastructure (Two-Stage OpenTofu)

Choose the customer's cloud provider directory under `deploy/infra/{aws,azure,gcp,onprem}`.

### Stage 1 — Provision Private VPC, KMS, Kubernetes, PostgreSQL, Kafka & WORM Bucket

All cloud `.tfvars` intentionally keep `bootstrap_argocd = false` on Stage 1 so `tofu plan/apply` creates EKS/AKS/GKE cleanly before the `helm` provider connects to the cluster:

```bash
cd deploy/infra/aws
tofu init -backend-config=backend.hcl
tofu plan -var-file=prod.tfvars -out=tfplan-stage1
tofu apply tfplan-stage1
```

### Stage 2 — Configure Private `kubeconfig` & Bootstrap In-Cluster Pull-Only Argo CD

```bash
# AWS example (Azure: az aks get-credentials; GCP: gcloud container clusters get-credentials)
aws eks update-kubeconfig --region us-east-1 --name "$(tofu output -raw cell_endpoints | jq -r .cluster_name)"
tofu apply -var-file=prod.tfvars -var="bootstrap_argocd=true"
```

### Wire OpenTofu Outputs into `deploy/helm/values-base.yaml`

Capture `tofu output -json` and update:
- `endpoints.*` (`objectStoreScheme`, `objectStoreEndpoint`, `objectStoreBucket`, `kafkaBootstrapServers`)
- **AWS S3 NetworkPolicy Egress (`security.objectStoreEgressCidrs`)**:
  - **Recommended:** Provision an S3 PrivateLink Interface Endpoint (`https://bucket.vpce-xxx.s3.<region>.vpce.amazonaws.com`) so egress stays inside the private VPC CIDR (`10.40.0.0/16`).
  - **If using AWS S3 Gateway VPC Endpoint (`https://s3.<region>.amazonaws.com`):** Add the regional AWS S3 Managed Prefix List CIDRs (`aws ec2 get-managed-prefix-list-entries --prefix-list-id pl-...`) to `security.objectStoreEgressCidrs` so CNI NetworkPolicies do not drop S3 packets.
  - **Custom S3 / MinIO Region:** If the object store region cannot be parsed from `objectStoreEndpoint`, inject `INTEGRENA_OBJECT_STORE_REGION` via `api.extraEnv` and `workers.*.extraEnv`.
- **IAM / Workload Identity ServiceAccount Annotations (`serviceAccounts.*.annotations`)**:
  - **AWS IRSA:** `eks.amazonaws.com/role-arn: <irsa_role_arns.api_readonly | ami_bulk>`
  - **GCP Workload Identity:** `iam.gke.io/gcp-service-account: <workload_identity_service_accounts.api_readonly | ami_bulk>`
- `config/connectors-manifest.json` (private HES / MDM / SAP endpoints)
- `config/web-runtime-config.json` (OIDC IdP authority & Operations Cockpit URL)

### Populate Customer Secret Store (ESO)

Populate the following 7 logical keys in AWS Secrets Manager / Azure Key Vault / GCP Secret Manager / OpenBao (referenced by `externalSecrets.remoteKeys`):

| Logical Key | Purpose |
| :--- | :--- |
| `integrena/database/url` | PostgreSQL 16 TLS connection string |
| `integrena/oidc/client_secret` | OIDC client secret for Operations Cockpit API |
| `integrena/object_store/access_key` | Object storage access key (optional when IRSA/Workload Identity is used) |
| `integrena/object_store/secret_key` | Object storage secret key (optional when IRSA/Workload Identity is used) |
| `integrena/hes/mtls_client_cert_pem` | HES / SAP mutual-TLS client certificate PEM |
| `integrena/hes/mtls_client_key_pem` | HES / SAP mutual-TLS client private key PEM |
| `integrena/hes/ca_bundle_pem` | Customer private PKI root/intermediate CA bundle PEM |

---

## Day 2: GitOps Deployment, Promotion & Rollback

### 1. Apply Per-Customer Argo CD Project & ApplicationSet

```bash
kubectl apply -f deploy/gitops/appproject-cell.yaml
kubectl apply -f deploy/gitops/applicationset-environments.yaml
```

### 2. Access Argo CD Privately (Zero Public Exposure)

```bash
kubectl port-forward svc/argocd-server -n argocd 8443:443
```

Sign in via OIDC SSO (`integrena-ops` group).

### 3. Production Release Promotion

1. Update `deploy/helm/values-prod.yaml` with the Cosign-verified immutable `sha256:...` digests published by `integrena-core`.
2. Open a PR targeting `main`. **Customer Cell Release Certification CI** enforces all 11 gates:
   - Zero secret leaks
   - 100% `values.schema.json` compliance
   - Non-placeholder, immutable `sha256` digest pinning on all prod workloads
   - HA replica counts & safe PDBs (`0 < minAvailable < replicaCount`)
   - AuthZ manifest 1:1 parity & NERC-CIP MFA step-up on `ops:replay_admin`
   - Argo CD `AppProject` repository/namespace isolation, `preserveResourcesOnDeletion: true`, and manual sync on `qa`/`prod`
   - OpenTofu SemVer tag pinning, provider declarations, WORM retention >= 365 days, and Day-0 `bootstrap_argocd = false`
3. After PR merge, review the live **App Diff** in Argo CD UI and click **Sync**.
4. For instant recovery, use **History and Rollback** in Argo CD UI or revert the Git commit.

---

## Sovereign On-Premises / Air-Gap Delivery

1. On a connected staging workstation, package and Cosign-verify the OCI bundle using `deploy/airgap/images.txt` and `integrena-infra/airgap-bundle/build-bundle.sh`.
2. Transfer the signed bundle across the customer's air-gap transfer diode.
3. Verify Cosign signatures and import into private Harbor:

```bash
./verify-signatures.sh --bundle-dir ./bundle
./import-to-private-registry.sh --bundle-dir ./bundle --target-registry harbor.utility.local/integrena
```

4. Apply the dedicated air-gap Argo CD `AppProject` and `Application` (zero public internet repos permitted):

```bash
kubectl apply -f deploy/gitops/appproject-onprem-airgap.yaml
kubectl apply -f deploy/gitops/application-onprem-airgap.yaml
```

> **Note on Intra-Cluster Transport Security:** Optional `polaris` serves ClusterIP HTTP on port `8181` inside `integrena-prod` (matching `integrena-cell`); sovereign on-premises clusters must enable CNI WireGuard/IPsec transparent encryption (Cilium/Calico) or service-mesh mTLS across pod-to-pod traffic.
