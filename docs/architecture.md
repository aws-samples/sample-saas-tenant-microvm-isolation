# Architecture

Mermaid sources for the architecture and request flow diagrams. The published diagram with AWS icons is [images/architecture.png](images/architecture.png) (source: [images/architecture.drawio](images/architecture.drawio)).

## Logical view

```mermaid
flowchart LR
  subgraph Clients
    TA[Tenant admin]
    EU[End user]
    PA[Platform admin]
  end

  subgraph Identity
    COG[Amazon Cognito user pool<br/>custom:tenantId<br/>pre token generation V2]
  end

  subgraph ControlPlane[Control plane]
    API[API Gateway HTTP API<br/>JWT authorizer]
    RT[Router Lambda]
    UP[Upload URL Lambda]
    ADM[Tenant admin Lambda]
    PRV[Provisioner Lambda]
    REC[Reconciler Lambda<br/>EventBridge Scheduler]
    OFF[Offboarding<br/>Step Functions]
    REG[(DynamoDB<br/>tenant registry)]
    BUS{{EventBridge bus<br/>tenant-lifecycle}}
    TAR[TenantAccessRole<br/>ABAC on tenantId]
  end

  subgraph SupplyChain[Code supply chain]
    CODE[(S3 tenant code bucket<br/>tenants/tenantId/code/)]
    SCAN[Step Functions scan workflow<br/>Lambda validate + CodeBuild scan<br/>Bandit, Semgrep, Inspector ScanSbom]
  end

  subgraph Runtime[Tenant runtime]
    IMG1[[MicroVM image<br/>tenant-runtime-basic 1 GB]]
    IMG2[[MicroVM image<br/>tenant-runtime-premium 4 GB]]
    VMA[MicroVM tenant A]
    VMB[MicroVM tenant B]
  end

  subgraph TenantResources[Tenant resources]
    DATA[(S3 tenant data bucket<br/>tenants/tenantId/data/)]
    SEC[Secrets Manager<br/>saas-microvm/tenants/tenantId/*]
  end

  subgraph Network[VPC]
    NC[VPC egress network connector]
    VPCE[VPC endpoints<br/>S3 gateway, Secrets Manager]
    NFW[Network Firewall + NAT<br/>optional allowlist mode]
  end

  TA -->|sign in| COG
  EU -->|sign in| COG
  PA -->|sign in| COG
  TA -->|POST code-uploads| API --> UP -->|presigned PUT| CODE
  CODE -->|ObjectCreated| SCAN -->|approved / rejected| REG
  SCAN -->|TenantCodeApproved| BUS --> PRV
  PA -->|onboard, tier, offboard| API --> ADM --> REG
  ADM --> BUS
  PRV -->|RunMicrovm + runHookPayload| VMA
  PRV --> REG
  IMG1 -.snapshot.-> VMA
  IMG2 -.snapshot.-> VMB
  EU -->|POST /tenants/A/run| API --> RT
  RT -->|lookup| REG
  RT -->|AssumeRole + tag tenantId=A| TAR
  RT -->|HTTPS + X-aws-proxy-auth| VMA
  VMA --> NC --> VPCE --> DATA
  VPCE --> SEC
  NC -.-> NFW
  REC --> REG
  REC -->|list, terminate, rotate| VMA
  BUS --> OFF
```

## Onboarding and code approval

```mermaid
sequenceDiagram
  autonumber
  participant PA as Platform admin
  participant TA as Tenant admin
  participant API as HTTP API
  participant ADM as Tenant admin Lambda
  participant UP as Upload URL Lambda
  participant S3 as S3 code bucket
  participant SF as Scan workflow
  participant REG as Registry
  participant BUS as EventBridge
  participant PRV as Provisioner

  PA->>API: POST /admin/tenants {tenantId, tier}
  API->>ADM: platform-admin group required
  ADM->>REG: PutItem state=ONBOARDED (condition: not exists)
  ADM->>ADM: create secret container, log group, Cognito group
  TA->>API: POST /tenants/{id}/code-uploads {sha256, size}
  API->>UP: tenant-admin group, claim tenantId == path
  UP-->>TA: presigned PUT to tenants/{id}/code/uploads/{uploadId}.zip
  TA->>S3: PUT zip (checksum enforced)
  S3->>SF: ObjectCreated (EventBridge)
  SF->>SF: validate archive (size, paths, symlinks, manifest)
  SF->>SF: CodeBuild scan (Bandit, Semgrep, sbomgen + Inspector ScanSbom)
  alt passes
    SF->>S3: copy to tenants/{id}/code/approved/{version}.zip
    SF->>REG: codeStatus=APPROVED, approvedVersion
    SF->>BUS: TenantCodeApproved
    BUS->>PRV: provision or rotate
  else fails
    SF->>REG: codeStatus=REJECTED, findingsKey
  end
```

## Invocation

```mermaid
sequenceDiagram
  autonumber
  participant EU as End user
  participant API as HTTP API (JWT authorizer)
  participant RT as Router Lambda
  participant REG as Registry
  participant STS as AWS STS
  participant MVM as lambda-microvms API
  participant VM as Tenant MicroVM
  participant S3 as Tenant data (S3)

  EU->>API: POST /tenants/A/run (access token)
  API->>RT: validated claims
  RT->>RT: check tenantId format
  RT->>RT: claim tenantId must equal path tenantId, else 403
  RT->>REG: GetItem A (consistent read)
  alt no ACTIVE MicroVM
    RT->>RT: Basic tier: synchronous ensure via Provisioner (lease), else 503 Retry-After
  end
  RT->>MVM: CreateMicrovmAuthToken(microvmId, port 8080, 5 min) [cached]
  RT->>STS: AssumeRole TenantAccessRole, tag tenantId=A, 15 min [cached]
  RT->>VM: POST https://{endpoint}/invoke  X-aws-proxy-auth, envelope {tenantId, requestId, credentials, input}
  VM->>VM: runtime agent checks envelope tenantId == bound tenantId
  VM->>VM: tenant worker runs handler with tenant credentials
  VM->>S3: GetObject tenants/A/data/... (allowed by ABAC)
  VM-->>RT: result
  RT->>REG: UpdateItem lastActive (sampled)
  RT-->>EU: 200 result
```

## CDK stacks

```mermaid
flowchart TD
  N[NetworkStack<br/>VPC, endpoints, SG,<br/>CfnNetworkConnector,<br/>optional Network Firewall]
  F[FoundationStack<br/>KMS key, S3 code and data buckets,<br/>DynamoDB registry, EventBridge bus]
  I[IdentityStack<br/>Cognito user pool, groups,<br/>app client, pre token Lambda]
  R[RuntimeImageStack<br/>build and execution roles,<br/>runtime asset, CfnMicrovmImage x2]
  S[SupplyChainStack<br/>scan state machine,<br/>CodeBuild project, validators]
  C[ControlPlaneStack<br/>HTTP API, Router, Upload, Admin,<br/>Provisioner, Reconciler, offboarding,<br/>TenantAccessRole]
  O[ObservabilityStack<br/>dashboard, alarms]
  P[ImagePipelineStack - optional<br/>base image watcher, CodePipeline]

  F --> R
  F --> S
  F --> C
  N --> C
  I --> C
  R --> C
  S --> C
  C --> O
  R --> P
```

## Components

| Component | Code | Stack |
|-----------|------|-------|
| Router | `control_plane/router` | ControlPlane |
| Provisioner | `control_plane/provisioner` | ControlPlane |
| Reconciler | `control_plane/reconciler` | ControlPlane |
| Tenant API (uploads, status) | `control_plane/tenant_api` | ControlPlane |
| Platform admin API | `control_plane/tenant_admin` | ControlPlane |
| Offboarding workflow steps | `control_plane/offboarding` | ControlPlane |
| Scan: validate archive, record result | `control_plane/scan/*` | SupplyChain |
| Scan: CodeBuild (Bandit, Semgrep, Inspector) | `control_plane/scan/codebuild` | SupplyChain |
| Pre token generation trigger | `control_plane/pre_token_generation` | Identity |
| Base image version lookup | `control_plane/base_image_lookup` | RuntimeImage |
| MicroVM cleanup on stack delete | `control_plane/cleanup` | ControlPlane |
| Base image watcher (optional) | `control_plane/image_watcher` | ImagePipeline |
| Runtime agent and worker | `runtime/` | RuntimeImage (code artifact) |
| Shared library (`saas_shared`) | `control_plane/shared` | Foundation (layer) |
