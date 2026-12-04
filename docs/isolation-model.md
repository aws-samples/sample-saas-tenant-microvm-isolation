# Isolation model

Each layer, the control that enforces it, the code that implements it, and the test that proves it.

| Layer | Control | Implemented in | Tested by |
|-------|---------|----------------|-----------|
| Compute | One MicroVM per tenant (Firecracker). The first `/run` hook binds it to a tenant; later `/run` calls get 409. | `control_plane/provisioner`, `runtime/agent/runtime.py` | `test_second_run_rejected`, probe `hook_rerun` |
| Caller identity | HTTP API JWT authorizer (Cognito access token). `tenantId` claim must equal the path tenant, and the caller needs the right group. ID tokens are rejected. | `saas_shared/claims.py` | `test_claims_and_ids.py`, `test_cross_tenant_jwt_is_forbidden`, `test_id_token_is_rejected` |
| Tenant attribute | `custom:tenantId` is immutable and not in the app client's write attributes. The pre token trigger only emits IDs that pass the regex. | `IdentityStack`, `control_plane/pre_token_generation` | `test_user_pool_tenant_attribute_immutable`, `test_user_cannot_change_own_tenant_attribute` |
| Routing | Router reads the tenant's MicroVM from the registry (consistent read) and fails closed on any gap. Blocked states (suspended, offboarding) return 403. | `control_plane/router` | `test_router.py` |
| MicroVM ingress | Auth tokens are per MicroVM, port 8080 only, 5-minute expiry. Only the Router and Provisioner can mint them. Hooks listen on 9000. | `saas_shared/microvms.py`, IAM in `ControlPlaneStack` | `test_token_for_other_microvm_is_rejected`, `test_hook_port_not_reachable_with_app_token`, `test_router_cannot_terminate_or_run` |
| In-VM tenant binding | The agent rejects envelopes whose `tenantId` differs from the bound tenant (and emits `EnvelopeTenantMismatch`, which alarms). | `runtime/agent/validation.py` | `test_envelope_for_other_tenant_rejected` |
| Data (S3) | Router assumes `TenantAccessRole` with session tag `tenantId`; policy resources use `${aws:PrincipalTag/tenantId}`. | `ControlPlaneStack`, `saas_shared/tenant_credentials.py` | `test_tenant_access_role_is_abac_scoped`, probe `other_s3`, `other_s3_write`, `list_all_tenants` |
| Secrets | Same ABAC role; resource ARN and KMS `EncryptionContext:SecretARN` both scoped to the tenant path. | `ControlPlaneStack` | probe `other_secret` |
| Shared execution role | Logs only. Not exposed to the worker's environment. | `RuntimeImageStack`, `worker_supervisor.py` | `test_execution_role_is_logs_only`, `test_worker_environment_is_allow_listed`, probe `env_credentials` |
| Network | VPC egress connector into isolated subnets. SG allows 443 to the Secrets Manager endpoint and the S3 prefix list only. Endpoint policies: this account only. Optional Network Firewall allow list. | `NetworkStack` | `test_microvm_security_group_isolated`, `test_endpoint_policies_restrict_to_account`, probes `external_https`, `other_endpoint`, `metadata`, `foreign_bucket` |
| In-VM process | Worker runs as `tenant` (uid 999), clean environment, `no_new_privs`, rlimits, own process group. Code is root-owned and read-only. | `worker_supervisor.py`, `tenant_worker.py`, `Dockerfile` | `scripts/runtime_smoke.sh`, probe `agent_environ` |
| Supply chain | SHA-256 check, zip validation, Bandit, Semgrep platform rules, Inspector SBOM scan. A rejected upload never replaces an approved version. | `SupplyChainStack` | `test_scan_and_apis.py`, `test_unsafe_code_is_rejected` |

## The trust anchor

IAM resource-level permissions for MicroVM operations stop at the **image**. A policy can't say "the Router may mint tokens only for tenant A's MicroVM". The Router plus the registry decide which MicroVM a tenant reaches, so:

- the Router is small and its authorization path is covered by unit tests,
- it fails closed on every missing or unexpected value,
- the runtime agent independently checks the envelope's tenant, and
- a mismatch is an alarm (`EnvelopeMismatch`), not just a log line.

## Credentials flow

```mermaid
sequenceDiagram
  participant RT as Router (trusted)
  participant STS
  participant VM as MicroVM agent (root)
  participant W as Tenant worker (uid tenant)
  participant S3
  RT->>STS: AssumeRole TenantAccessRole, tag tenantId=A, 15 min
  RT->>VM: POST /invoke envelope with credentials
  VM->>VM: check envelope tenantId equals bound tenant
  VM->>VM: store credentials, strip them from the input
  VM->>W: input over Unix socket
  W->>VM: GET 127.0.0.1:9100/creds with per-VM bearer token
  W->>S3: GetObject tenants/A/data/... (allowed)
  W->>S3: GetObject tenants/B/data/... (AccessDenied)
```
