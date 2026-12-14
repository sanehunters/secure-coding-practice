# IaC, containers and cloud

Scope: Dockerfiles, Kubernetes manifests/Helm, Terraform/OpenTofu/CloudFormation and cloud IAM, written so Checkov, Trivy (misconfig) and KICS policies pass and the deployment is least-privilege by default.

## TL;DR rules
- **IAC-01** State the secure value explicitly. Policy-as-code treats a missing attribute (encryption, public access block, `runAsNonRoot`) as a failure.
- **IAC-02** Containers run as a non-root numeric `USER`, with a pinned base image digest, minimal/distroless base, multi-stage build, no secrets in layers.
- **IAC-03** Pods: `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, CPU/memory requests and limits.
- **IAC-04** Never `privileged: true`, `hostNetwork/hostPID/hostIPC: true`, `hostPath` mounts, or the Docker socket in a workload.
- **IAC-05** RBAC and IAM: no `*` actions/resources/verbs, no `cluster-admin` for apps, one role/service account per workload, `automountServiceAccountToken: false` unless needed.
- **IAC-06** Storage is private and encrypted: block public access, encryption at rest with KMS, versioning/backups, access logs.
- **IAC-07** No inbound `0.0.0.0/0` (or `::/0`) except 80/443 on load balancers; databases and admin ports never public.
- **IAC-08** Enforce TLS in transit (HTTPS listeners with modern policy, `rds.force_ssl`, bucket policy denying non-TLS).
- **IAC-09** Require IMDSv2 on instances (`http_tokens = "required"`); private Kubernetes API endpoints where possible.
- **IAC-10** Enable audit logging (CloudTrail/Activity Log/Audit Logs), with log storage protected from the workloads it audits.
- **IAC-11** Secrets come from a secret manager reference, never literals in templates, variables defaults, Helm values or `ENV`.
- **IAC-12** Remote state is encrypted, access-restricted and locked; never commit `*.tfstate` or `.terraform/`.
- **IAC-13** Default-deny network: Kubernetes `NetworkPolicy` per namespace; security groups allow only required peers.

Map: CWE-250, CWE-269, CWE-732, CWE-284, CWE-311, CWE-319, CWE-798 · ASVS 5.0 V13.2.2, V13.3.1, V13.4.2 · OWASP A02:2025, A01:2025

## How IaC scanners work
| Tool | Model | Check families |
|---|---|---|
| Checkov | Graph + attribute policies (Python/YAML) over Terraform plan/HCL, CloudFormation, K8s, Helm, Kustomize, Dockerfile, ARM/Bicep, GitHub Actions | `CKV_AWS_*`, `CKV_AZURE_*`, `CKV_GCP_*`, `CKV_K8S_*`, `CKV_DOCKER_*`, `CKV_GHA_*`, `CKV2_*` (graph/cross-resource) |
| Trivy (misconfig) | Rego policies (former tfsec/defsec) per provider/service; plus image vuln/secret scanning | AWS/Azure/GCP service checks, Kubernetes (PSS baseline/restricted), Dockerfile, Helm |
| KICS | Rego queries per platform with category tags | Access control, encryption, insecure configurations, networking, observability, secret management, supply chain |

They match **resource attributes**, so: write each secure attribute; avoid computing security-relevant values dynamically when a literal works; separate resources (e.g. `aws_s3_bucket_public_access_block`) count only if present.

## Dockerfile
| Don't (insecure) | Do (secure) | Why / CWE |
|---|---|---|
| `FROM python:latest` | `FROM python:3.12-slim@sha256:<digest>` | Mutable tag; A03:2025 |
| No `USER` (root) | `USER 10001:10001` after creating the user | CWE-250 |
| `ADD https://.../tool.tgz /` | `COPY`; download in build stage with checksum verify | CWE-494 |
| `ENV API_KEY=...` / `ARG TOKEN` | `RUN --mount=type=secret,id=token ...` | CWE-538 |
| `RUN apt-get install -y curl vim sudo` in runtime image | Multi-stage; runtime has only the app | Attack surface |
| `COPY . .` with `.git`, `.env` | `.dockerignore` excluding `.git`, `.env*`, keys, `node_modules` | ASVS 5.0 V13.4.1 |
| `curl ... \| sh` | Pinned package or verified download | CWE-494 |
| No `HEALTHCHECK` (Checkov flags) | `HEALTHCHECK` or orchestrator probes | Availability |

```dockerfile
FROM golang:1.23@sha256:<digest> AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/app ./cmd/app

FROM gcr.io/distroless/static-debian12:nonroot@sha256:<digest>
COPY --from=build /out/app /app
USER 65532:65532
ENTRYPOINT ["/app"]
```

## Kubernetes
| Don't | Do | Why / CWE |
|---|---|---|
| No `securityContext` | Restricted context below; namespace label `pod-security.kubernetes.io/enforce: restricted` | CWE-250 |
| `image: app:latest` | `image: registry/app@sha256:<digest>`; `imagePullPolicy` irrelevant then | Integrity |
| Secrets as plain `env.value` | `valueFrom.secretKeyRef` / mounted files from External Secrets / CSI | CWE-798 |
| `Role` with `verbs: ["*"]`, `resources: ["*"]`, `secrets` `get/list` | Named verbs/resources; no secret listing | CWE-269 |
| Default service account with token | Dedicated SA, `automountServiceAccountToken: false` | Lateral movement |
| No limits | `resources.requests/limits` | CWE-400 |
| `type: LoadBalancer` for internal services | `ClusterIP` + Ingress with TLS | Exposure |
| No NetworkPolicy | Default-deny ingress/egress + explicit allows | Lateral movement |

```yaml
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: app
      image: registry.example.com/app@sha256:<digest>
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: { drop: ["ALL"] }
      resources:
        requests: { cpu: 100m, memory: 128Mi }
        limits: { memory: 256Mi }
```

## Terraform / cloud resources
| Don't | Do | Why / CWE |
|---|---|---|
| S3 bucket with `acl = "public-read"` or no public access block | `aws_s3_bucket_public_access_block` all four `true`; SSE-KMS; versioning; access logging | CWE-284, CWE-311 |
| `cidr_blocks = ["0.0.0.0/0"]` on 22/3389/5432 | Bastion/SSM Session Manager; specific CIDRs/SG references | CWE-284 |
| `publicly_accessible = true` on RDS; `storage_encrypted` unset | `false`; `storage_encrypted = true`, `kms_key_id`; `deletion_protection = true` | CWE-311 |
| Instance metadata v1 | `metadata_options { http_tokens = "required" }` | SSRF → credential theft |
| KMS key without rotation | `enable_key_rotation = true` | ASVS 5.0 V13.3.4 |
| `variable "password" { default = "..." }` | No default, `sensitive = true`, value from secret manager | CWE-798 |
| Local or unencrypted state | Remote backend with encryption, locking, restricted IAM | State contains secrets |
| Storage account / GCS bucket public, HTTP allowed | `allow_nested_items_to_be_public = false`, `https_traffic_only_enabled = true`, `min_tls_version = "TLS1_2"`; GCS `uniform_bucket_level_access` + `public_access_prevention = "enforced"` | CWE-319 |
| Logging disabled | CloudTrail multi-region + log validation; Azure diagnostic settings; GCP audit logs | ASVS 5.0 V16.4.3 |

## Cloud IAM
| Don't | Do |
|---|---|
| `"Action": "*"`, `"Resource": "*"` | Specific actions on specific ARNs; conditions (`aws:SourceVpc`, tags) |
| `iam:PassRole` on `*` | Scope `PassRole` to named roles |
| Long-lived access keys for apps/CI | Instance/workload roles, IRSA/EKS Pod Identity, GKE/Azure Workload Identity, CI OIDC |
| Human admin used by automation | Separate service identity per workload |
| Wildcard trust policies (`"Principal": "*"`, OIDC `sub` wildcard on org) | Exact principals/subjects; `ExternalId` for third parties |
| Roles granted at org/subscription/project root | Narrowest scope; permission boundaries / SCPs / org policies as guardrails |

## References
- [../vendor/owasp-cheatsheets/cheatsheets/Infrastructure_as_Code_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Infrastructure_as_Code_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Docker_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Docker_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Kubernetes_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Kubernetes_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Serverless_FaaS_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Serverless_FaaS_Security_Cheat_Sheet.md)
- [../vendor/owasp-top10/2025/docs/en/A02_2025-Security_Misconfiguration.md](../vendor/owasp-top10/2025/docs/en/A02_2025-Security_Misconfiguration.md)
- Kubernetes Pod Security Standards: https://kubernetes.io/docs/concepts/security/pod-security-standards/
- Checkov policies: https://www.checkov.io/5.Policy%20Index/all.html · Trivy misconfig: https://trivy.dev/ · KICS queries: https://docs.kics.io/latest/queries/all-queries/
