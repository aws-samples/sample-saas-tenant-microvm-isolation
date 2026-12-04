# Threat model (STRIDE)

Trust boundaries: **internet → HTTP API**, **control plane → MicroVM endpoint**, **agent → tenant worker** (inside one MicroVM), **MicroVM → AWS services**, **tenant upload → code bucket**.

| # | Threat | Boundary | Mitigation | Residual risk |
|---|--------|----------|------------|---------------|
| S1 | User of tenant A calls tenant B's routes | Internet → API | JWT authorizer, claim-equals-path check, group check | Bugs in Router; covered by tests |
| S2 | User changes own `custom:tenantId` | Internet → Cognito | Attribute immutable, excluded from client write attributes | None known |
| S3 | Attacker calls a MicroVM endpoint directly | Internet → MicroVM | Endpoint requires a per-MicroVM JWE token; only two roles can mint | Token leakage from Router logs: tokens are never logged |
| S4 | Tenant code calls the hook port to rebind the VM to another tenant | Worker → agent | `/run` accepts only its first call; hooks port never in a token | Tenant could call other hooks (`/resume`) on localhost; they are idempotent and tenant-local |
| T1 | Upload tampered between issue and scan | Upload → bucket | Presigned POST fixes key and declared SHA-256; validator recomputes | None known |
| T2 | Zip-slip or symlink escape during extraction | Bundle → VM disk | Validator rejects; agent re-checks every path before writing | None known |
| T3 | Tenant code modifies its own code or the agent | Worker → disk | Code and agent root-owned, read-only to `tenant`; agent in a separate uid | Root escalation in the guest kernel; contained by the VM boundary |
| R1 | Tenant denies running a request | — | API access logs with `sub` and `tenantId`; Router EMF records per request | Logs retained 30 days by default |
| I1 | Tenant A reads tenant B's S3 data or secrets | MicroVM → AWS | ABAC credentials scoped by `${aws:PrincipalTag/tenantId}`; KMS context check on secrets | Mis-typed policy; covered by CDK assertions and probe |
| I2 | Tenant uses the shared execution role | MicroVM → AWS | Role has logs write only; worker environment allow-listed | If the platform exposes the execution role's credentials inside the guest, a tenant could write log events into another tenant's log group |
| I3 | Exfiltration to the internet or an attacker bucket | MicroVM → network | Isolated subnets, SG 443 to endpoints only, endpoint policies `aws:ResourceAccount` | Allow-list mode permits listed domains; choose them carefully |
| I4 | Tenant reaches another tenant's MicroVM | MicroVM → MicroVM | No route in isolated mode; firewall drops `*.lambda-microvm.*` in allowlist mode; tokens required anyway | None known |
| I5 | Snapshot reuse leaks secrets between MicroVMs | Image → MicroVM | No tenant data at build time; per-VM token generated in `/run`; AWS snapshot-safe OpenSSL base | None known |
| D1 | Noisy tenant exhausts shared capacity | API, account quota | One MicroVM per tenant (4x burst cap), stage throttling, per-tenant metrics | Account-level MicroVM memory quota is shared; alarm on `QuotaExceeded` |
| D2 | Runaway handler blocks a tenant | Worker | Per-request timeout; worker restarted on timeout | Affects only that tenant |
| E1 | Malicious code passes the scan | Supply chain | Scan is hygiene only; isolation does not depend on it (probe passes on purpose) | By design |
| E2 | Control plane role misuse | Control plane | Least privilege per function: only Provisioner runs MicroVMs and passes the role; only Router assumes the tenant role | Admin of the AWS account can do anything |
