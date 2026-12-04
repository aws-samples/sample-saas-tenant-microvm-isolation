# Security

## Reporting a vulnerability

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications). Please do **not** open a public issue for security problems.

## Disclaimer

This sample is for learning and evaluation. It is not production ready. It runs untrusted code, so a mistake in how you adapt it can expose one tenant's data to another. Before you run it with real tenants or real data, apply the [production hardening recommendations](#production-hardening-recommendations), review [docs/threat-model.md](docs/threat-model.md), and have your own security team review the result. You are responsible for the security of anything you deploy from this sample.

## AWS services used

| Service | Purpose | Security-relevant configuration |
|---------|---------|---------------------------------|
| AWS Lambda MicroVMs | One isolated runtime per tenant | Port-scoped auth tokens; VPC egress connector; logs-only execution role |
| AWS Lambda | Control plane functions | Python 3.14, least-privilege role per function, KMS-encrypted environment |
| Amazon API Gateway (HTTP API) | Public entry point | Cognito JWT authorizer on every route; stage throttling; access logs |
| Amazon Cognito | Tenant and admin identity | Admin-only sign-up; immutable `custom:tenantId`; Essentials feature plan |
| AWS STS | Per-request tenant credentials | 15-minute sessions tagged `tenantId` (ABAC) |
| Amazon DynamoDB | Tenant registry | KMS encryption; point-in-time recovery |
| Amazon S3 | Tenant code and data | KMS encryption; TLS-only; public access blocked; versioning; access logs |
| AWS Secrets Manager | Per-tenant secrets | KMS encryption; tenant-scoped ARNs |
| AWS KMS | Encryption for all of the above | One customer managed key, rotation on |
| Amazon VPC | MicroVM egress | Isolated subnets; S3 gateway and Secrets Manager interface endpoints with account-scoped policies; optional AWS Network Firewall |
| AWS Step Functions | Code scan and offboarding workflows | KMS-encrypted logs, ERROR level only |
| AWS CodeBuild | Static analysis and dependency scan of uploads | No access to tenant data or secrets |
| Amazon Inspector | `ScanSbom` for dependency CVEs | Called from CodeBuild |
| Amazon EventBridge | Lifecycle events and scheduling | Custom bus |
| Amazon SQS, Amazon SNS | Dead-letter queues, alarm notifications | KMS encryption; TLS-only |
| Amazon CloudWatch | Logs, metrics, alarms, dashboard | KMS-encrypted log groups; 30-day retention |

## Prerequisites and permissions

- Deploy with an IAM principal that can run `cdk deploy` (the CDK bootstrap roles). The stacks create IAM roles, KMS keys, VPC resources, and Cognito user pools, so the deploying principal effectively has administrator scope over what it creates. Use a dedicated, non-production account for the sample.
- The demo scripts (`scripts/`) use your AWS credentials for operator actions (Cognito user creation, Secrets Manager writes, CloudFormation reads) and Cognito tokens for API calls.
- `scripts/demo_bootstrap.py` writes demo user passwords to `.demo-users.json` (mode `0600`, git-ignored). Delete it when you finish.
- Shell access to MicroVMs (`SHELL_INGRESS`) is never enabled. A unit test enforces this.

## Security controls

| Control | Where |
|---------|-------|
| One Firecracker MicroVM per tenant; a MicroVM is bound to one tenant by its first `/run` hook and never serves another | Provisioner, `runtime/agent/runtime.py` |
| JWT (Cognito access token) on every API route; tenant claim must equal the path tenant | HTTP API authorizer, `saas_shared/claims.py` |
| `custom:tenantId` is immutable and not writable by the app client | `IdentityStack` |
| MicroVM endpoints accept only port-8080 auth tokens minted by the Router or Provisioner; hooks on port 9000 are never in a token | `saas_shared/microvms.py` |
| Tenant AWS access only through 15-minute ABAC credentials tagged `tenantId`, vended by the Router | `TenantAccessRole`, `saas_shared/tenant_credentials.py` |
| Shared MicroVM execution role grants CloudWatch Logs writes only | `RuntimeImageStack` |
| No internet egress in the default `isolated` mode; VPC endpoint policies allow only listed object actions on this account's resources | `NetworkStack` |
| Tenant code runs as an unprivileged user with a clean environment, `no_new_privs`, and resource limits | `runtime/agent/worker_supervisor.py`, `runtime/worker/tenant_worker.py` |
| Uploads are checked for SHA-256, zip-slip, symlinks, size, and manifest, then scanned with Bandit, Semgrep, and Amazon Inspector | `SupplyChainStack` |
| KMS encryption for buckets, table, secrets, queues, logs; TLS-only bucket policies | `FoundationStack` |

## Known security considerations

These are accepted for the sample and must be addressed before production use.

| # | Consideration | Risk if not addressed | Where |
|---|---------------|-----------------------|-------|
| 1 | The KMS key policy delegates to the account root (CDK default) | Any principal in the account with `kms:*` in IAM can administer or disable the key that protects all tenant data | `infra/stacks/foundation_stack.py` |
| 2 | Stateful resources default to `RemovalPolicy.DESTROY` | `cdk destroy` deletes tenant data, the registry, the key, and the user pool | `foundation_stack.py`, `identity_stack.py`, `runtime_image_stack.py` |
| 3 | The runtime agent runs as root inside the MicroVM | A bug in the agent's servers (ports 9000, 8080, 9100) would run as root inside that tenant's MicroVM. Tenant code itself runs as the unprivileged `tenant` user | `runtime/Dockerfile` |
| 4 | Cognito MFA is optional and threat protection is off | Admins and tenant users sign in with a password alone; credential stuffing isn't detected | `infra/stacks/identity_stack.py` |

Other limitations:

- IAM scopes MicroVM operations to the image, not the individual MicroVM. The Router and registry decide which MicroVM a tenant reaches; keep that code small and tested.
- The static scan is a hygiene check, not an isolation boundary. `sample_tenants/isolation-probe` passes the scan on purpose.
- Lambda MicroVMs is a new service. Check Region availability, account quotas, and current service behavior in the [Lambda MicroVMs documentation](https://docs.aws.amazon.com/lambda/latest/dg/lambda-microvms-guide.html) before you build on this sample.

## Production hardening recommendations

1. **KMS key policy.** Replace the account-root statement with one scoped to your deployment role (for example `arn:aws:iam::ACCOUNT_ID:role/DeployRole`) for key administration, and grant usage only to the roles that need it.
2. **Data retention.** Deploy with `-c retainData=true` (or make `RETAIN` the default), enable Cognito user pool deletion protection, and back up the registry and buckets. Keep `cdk destroy` out of production pipelines.
3. **Runtime agent privileges.** Move the privilege drop into a short-lived launcher, or run the agent as a non-root user that holds only `CAP_SETUID` and `CAP_SETGID`. Don't grant those capabilities to the Python interpreter that tenant code also runs on.
4. **Authentication.** Set `mfa=cognito.Mfa.REQUIRED`, move the user pool to the Plus feature plan, and enforce threat protection. Use SRP or a hosted UI instead of `USER_PASSWORD_AUTH`.
5. **Scanner supply chain.** Keep the Semgrep and Bandit versions pinned to ones you have reviewed. When you upgrade `inspector-sbomgen`, update `SBOMGEN_VERSION` and `SBOMGEN_SHA256` in the buildspec together, from the Amazon Inspector documentation.
6. **Base images.** Pin `public.ecr.aws/lambda/microvms:al2023-minimal` and the Lambda MicroVM base image version, and roll forward through the image pipeline (`-c enableImagePipeline=true`) on a schedule.
7. **Egress.** Stay on `isolated` mode unless tenants need external APIs. In `allowlist` mode, keep the domain list short and review it.
8. **Monitoring.** Subscribe to the alarm topic (`-c alarmEmail=...`), and treat `EnvelopeMismatch` as a security incident. Enable AWS CloudTrail, Amazon GuardDuty, and AWS Security Hub in the account.
9. **Per-tenant quotas.** Add per-tenant request limits at the edge (for example REST API usage plans or AWS WAF rate rules) if tenants call the API directly.
10. **Review.** Have your security team review the isolation model, run the isolation tests against your deployment, and repeat both after every change to IAM, networking, or the runtime.

## Resource cleanup

```bash
make destroy
```

A custom resource terminates every MicroVM from the sample's images before the images are deleted. With the default `retainData=false`, the buckets, registry, key (after the KMS waiting period), and user pool are deleted. With `retainData=true`, delete the retained resources yourself. Secrets created for tenants are scheduled for deletion with a 7-day recovery window when a tenant is offboarded; delete any remaining `saas-microvm/tenants/*` secrets after `cdk destroy`. Also delete `.demo-users.json`.

## Dependencies

| Component | Dependency | Version |
|-----------|-----------|---------|
| CDK app | `aws-cdk-lib`, `constructs`, `cdk-nag` | 2.278.0, >=10.8.1,<11, 3.1.0 |
| CDK CLI | `aws-cdk` (npm) | 2.1149.0 |
| Lambda layer | `boto3`, `botocore` | 1.44.10 |
| MicroVM runtime (tenant libraries) | `boto3` | 1.44.10 |
| Scanner (CodeBuild) | `bandit`, `semgrep`, `boto3`, `inspector-sbomgen` | 1.9.4, 1.186.0, 1.44.10, 1.17.7 (SHA-256 verified; the build fails on mismatch) |
| Development | `pytest`, `moto`, `ruff`, `bandit`, `locust` | see `requirements-dev.txt` |

Check these for known vulnerabilities before you deploy, for example with `pip-audit` and `npm audit`, and update them regularly.

As of 2026-12-03, `npm audit` reports no vulnerabilities. `pip-audit` reports 8 CVEs, all in packages that `semgrep` 1.186.0 pins exactly: `mcp` 1.29.0 (5), `opentelemetry-api` 1.37.0 (2), and `wcmatch` 8.5.2 (1). The latest Semgrep (1.187.0) pins the same versions, so the fix has to come from Semgrep. These packages are only installed in the CodeBuild scan job, which runs `semgrep scan` with metrics off. It doesn't start Semgrep's MCP server or export telemetry. No package that ships in the Lambda functions or the MicroVM runtime is affected.
