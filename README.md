# Run untrusted tenant code in isolated AWS Lambda MicroVMs

Many SaaS products let customers extend them with their own code: transformation scripts, pricing or validation rules, webhooks, plugins, or AI-generated automations. Running that code safely is hard. Shared containers risk noisy neighbors and cross-tenant data leaks, a cluster per tenant is expensive and slow to provision, and standard Lambda functions don't fit code that needs a long-lived runtime or its own endpoint.

This sample shows one way to solve it with [AWS Lambda MicroVMs](https://docs.aws.amazon.com/lambda/latest/dg/lambda-microvms-guide.html):

- **One MicroVM per tenant.** Each tenant's code runs in its own Firecracker MicroVM, started in seconds from a hardened image snapshot.
- **A control plane that routes by tenant.** Amazon API Gateway, Amazon Cognito, AWS Lambda, and Amazon DynamoDB authenticate every request, check the tenant claim, and send the request to that tenant's MicroVM only.
- **Scoped access.** Tenant code gets short-lived credentials that reach only its own S3 prefix and secrets, and has no route to the internet or to other tenants.
- **A code supply chain.** Uploaded code is validated and scanned (Bandit, Semgrep, Amazon Inspector) before it can run.
- **Tiers and lifecycle.** Basic and Premium tiers with different MicroVM sizes and idle behavior, plus automatic rotation, tier changes, and offboarding.
- **Tests that try to break it.** A deliberately malicious tenant probes for cross-tenant and network escapes; every attempt must fail.

You can deploy it with AWS CDK (Python), run a three-tenant demo, and use it as a starting point for your own multi-tenant code execution platform.

> [!IMPORTANT]
> This is a reference implementation for learning and evaluation. It is not a production SaaS platform. Review [SECURITY.md](SECURITY.md) and [docs/threat-model.md](docs/threat-model.md) before you adapt it.

> [!WARNING]
> Deploying this sample creates AWS resources that incur charges, including running MicroVMs, a VPC interface endpoint, Cognito monthly active users, and CodeBuild minutes. See [docs/cost.md](docs/cost.md) for the cost drivers, and run `make destroy` when you finish.

## Architecture

![Architecture](docs/images/architecture.png)

The editable source is [docs/images/architecture.drawio](docs/images/architecture.drawio).

### Onboarding and code approval

1. A platform admin onboards the tenant through the HTTP API. The Admin APIs function adds it to the tenant registry.
2. The tenant admin requests an upload URL. The Tenant API function checks the tenant in the registry and returns a presigned S3 POST.
3. The tenant admin uploads the code bundle to the tenant code bucket. The upload uses the Tenant API's permissions (dashed arrow).
4. The upload rule starts the scan workflow.
5. The scan workflow validates the bundle and scans it, including an Amazon Inspector SBOM scan.
6. The scan workflow records the result in the registry.
7. If the code passes, the scan workflow publishes `TenantCodeApproved` to the lifecycle event bus.
8. An EventBridge rule on that bus invokes the Provisioner.
9. The Provisioner starts a MicroVM for the tenant. The MicroVM downloads the approved code through the S3 VPC endpoint and writes its logs to the tenant's log group.
10. The Provisioner records the MicroVM in the registry.

### Request handling

11. A tenant user signs in to Amazon Cognito and gets an access token with a `tenantId` claim.
12. The user calls the HTTP API, which validates the token.
13. The Router checks that the token's `tenantId` matches the tenant in the path, then looks up the tenant's MicroVM in the registry. A mismatch returns 403. If a Basic-tier tenant has no running MicroVM, the Router calls the Provisioner (dashed arrow).
14. The Router assumes the tenant access role, tagged with the `tenantId`, and gets short-lived credentials for that tenant only.
15. The Router sends the request and the tenant's credentials to the tenant's MicroVM.
16. Tenant code reaches only its own data and secrets, through VPC endpoints. It has no internet access.

### Operations

17. EventBridge Scheduler runs the Reconciler every 5 minutes.
18. The Reconciler compares the registry with the running MicroVMs.
19. The Reconciler terminates MicroVMs that no tenant uses.
20. To offboard a tenant, the platform admin calls the HTTP API. The Admin APIs function marks the tenant as offboarding and starts the offboarding workflow.
21. The offboarding workflow terminates the tenant's MicroVMs, deletes its code, data, secrets, and logs, disables its users, and updates the registry.

Amazon CloudWatch provides the dashboard and alarms. AWS KMS encrypts the buckets, registry, and secrets.

Full diagrams: [docs/architecture.md](docs/architecture.md). Isolation controls and their tests: [docs/isolation-model.md](docs/isolation-model.md).

## Prerequisites

- An AWS account and Region where Lambda MicroVMs is available, with quota for at least a few GB of MicroVM memory
- AWS CLI v2, recent enough to have the `lambda-microvms` commands, with credentials for the account
- Python 3.14
- Node.js 22 or later (for the AWS CDK CLI, pinned in `package.json`)
- Docker with ARM64 support, only for the optional local runtime smoke test
- The account bootstrapped for CDK: `npx cdk bootstrap aws://<account>/<region>`

## Deploy

```bash
git clone https://github.com/aws-samples/sample-saas-tenant-microvm-isolation.git
cd sample-saas-tenant-microvm-isolation

make install                    # venv + Python deps + CDK CLI
make test                       # unit tests and CDK assertions, no AWS access needed
export AWS_REGION=us-east-1     # a Region with Lambda MicroVMs
make deploy                     # all stacks, isolated egress mode
```

The first deploy builds two MicroVM images (Basic 1 GB, Premium 4 GB) and can take a while. Stacks:

| Stack | Contents |
|-------|----------|
| `SaasMicrovm-Foundation` | KMS key, code and data buckets, tenant registry, lifecycle event bus, Lambda layers |
| `SaasMicrovm-Network` | VPC, isolated subnets, VPC endpoints, MicroVM security group, Lambda network connector (optional Network Firewall) |
| `SaasMicrovm-Identity` | Cognito user pool, groups, pre token generation trigger |
| `SaasMicrovm-RuntimeImage` | MicroVM images per tier, build role, shared execution role |
| `SaasMicrovm-SupplyChain` | Upload scan workflow (Lambda + CodeBuild + Inspector) |
| `SaasMicrovm-ControlPlane` | HTTP API, Router, Provisioner, Reconciler, admin APIs, offboarding workflow, TenantAccessRole |
| `SaasMicrovm-Observability` | Dashboard and alarms |

## Run the demo

```bash
make demo
```

This creates a platform admin and three tenants (`tenant-a`, `tenant-b`, `tenant-probe`), each with an admin and a user, uploads each tenant's sample code, and waits until every tenant has an `ACTIVE` MicroVM. Passwords go to `.demo-users.json` (git-ignored).

```bash
# Tenant A prices a cart with its own price table
python scripts/invoke.py --tenant tenant-a --data '{"items": [{"sku": "A-100", "qty": 3}], "coupon": "SAVE10"}'

# Tenant A's user tries tenant B: 403
python scripts/invoke.py --tenant tenant-b --as user@tenant-a.example.com

# Admin actions
python scripts/tenant_admin.py status --tenant tenant-a
python scripts/tenant_admin.py tier --tenant tenant-a --tier premium
python scripts/tenant_admin.py upload --tenant tenant-a --dir sample_tenants/tenant-a-pricing-rules --wait
```

## Test isolation

```bash
make test-integration                                                 # cross-tenant negative tests
RUN_INTEGRATION=1 .venv/bin/python -m pytest tests/integration/test_lifecycle.py -v   # changes state; offboards tenant-probe
locust -f tests/load/locustfile.py --headless -u 52 -r 10 -t 5m       # noisy-neighbor load test
```

`tests/integration/test_isolation.py` runs `sample_tenants/isolation-probe`, a deliberately malicious tenant that tries to read other tenants' data and secrets, reach the internet, the metadata service, and other MicroVMs, re-run the `/run` hook, and find the execution role's credentials. Every attempt must come back `blocked`.

`make smoke` builds the runtime image locally and checks, inside the container, that tenant code runs as the unprivileged `tenant` user and can't read the agent's environment.

## Configuration

Set in `cdk.json` or with `-c key=value`:

| Key | Default | Notes |
|-----|---------|-------|
| `egressMode` | `isolated` | `allowlist` adds Network Firewall + NAT; needs `egressAllowedDomains` |
| `tiers` | basic 1 GB, premium 4 GB | Baselines: 512, 1024, 2048, 4096, 8192 MiB; peak is 4x |
| `baseImageVersion` | latest available at first deploy | Pin to control when images rebuild |
| `architecture` | `ARM_64` | `X86_64` needs base image version 3+ |
| `authTokenMinutes` | 5 | MicroVM auth token lifetime |
| `tenantCredentialSeconds` | 900 | ABAC credential lifetime (900–3600) |
| `enableImagePipeline` | false | Weekly base image check and rebuild |
| `alarmEmail` | none | SNS email subscription for alarms |
| `retainData` | false | Keep buckets, table, and key on `cdk destroy` |

## Clean up

```bash
make destroy
```

A custom resource terminates all MicroVMs from the sample's images first. With the default `retainData=false`, buckets and the registry are deleted.

## Repository layout

```
app.py, cdk.json          CDK app and configuration
infra/                    CDK stacks and constructs
control_plane/            Lambda functions (+ shared library layer, scan buildspec)
runtime/                  MicroVM image: Dockerfile, runtime agent, tenant worker
sample_tenants/           Tenant bundles: two samples, an isolation probe, a rejected example
scripts/                  Demo bootstrap, invoke, admin actions, local runtime smoke test
tests/                    unit, infra (CDK assertions), integration, load, runtime_smoke
docs/                     Architecture, isolation model, threat model, tenant contract, operations, cost
```

## Security

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information. For the sample's security model, known considerations, and production hardening steps, see [SECURITY.md](SECURITY.md).

## Contributing

Contributions are welcome. See [CONTRIBUTING](CONTRIBUTING.md). Run `make lint test` before you open a pull request.

## License

This library is licensed under the MIT-0 License. See the [LICENSE](LICENSE) file.
