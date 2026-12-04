# Operations

## Lifecycle events

| Event | What happens |
|-------|--------------|
| Code approved | `TenantCodeApproved` → Provisioner rotates: start new MicroVM, health check, switch registry, mark old as draining. Reconciler terminates the draining one after 2 minutes. |
| Tier change | `PATCH /admin/tenants/{id} {"tier": ...}` → rotation onto the other tier's image. |
| Basic idle | Idle policy suspends after 300 s and terminates after 3,600 s suspended. Reconciler marks the tenant `DORMANT`; the next request starts a MicroVM from the snapshot (Router calls the Provisioner synchronously). |
| 8-hour limit | Reconciler rotates `ACTIVE` MicroVMs within 30 minutes of `expiresAt` (premium always, basic if active in the last hour). |
| Base image patched | Optional `ImagePipelineStack` (`-c enableImagePipeline=true`) rebuilds images weekly when a new base version appears. Reconciler rotates tenants with an older `imageVersion`, 20 per run. |
| Suspend tenant | `PATCH {"state": "SUSPENDED_BY_ADMIN"}` terminates its MicroVMs and blocks the Router. `{"state": "DORMANT"}` re-enables it. |
| Offboard | `DELETE /admin/tenants/{id} {"confirm": id}` → Step Functions: terminate, purge S3 (all versions), schedule secret deletion (7 days), delete log group, disable users, tombstone. |

## Alarms (ObservabilityStack)

| Alarm | Meaning | First check |
|-------|---------|-------------|
| `ProvisionerErrors`, `ProvisionFailed` | MicroVM didn't start or failed its health check | Registry `lastError`; tenant log group `/<prefix>/tenants/<id>`; image build logs |
| `QuotaExceeded` | Account MicroVM memory quota or capacity reached | Service Quotas → Lambda MicroVMs; terminate idle MicroVMs |
| `PremiumCold` | A premium tenant had no running MicroVM | Provisioner DLQ; reconciler logs |
| `EnvelopeMismatch` | A MicroVM got a request for another tenant | Treat as an incident: routing bug |
| `Dlq*` | Async invocation failed after retries | Message body has the event; redrive after fixing |
| `ApiServerErrors` | HTTP API 5xx | Router logs, then tenant logs |

## Troubleshooting

| Symptom | Likely cause |
|---------|--------------|
| Image stuck in `CREATING` or `CREATE_FAILED` | `/aws/lambda-microvms` build log group `/<prefix>/microvm-images/<tier>`; Dockerfile package install needs build-time internet |
| `run-microvm` fails with `ValidationException` on the connector | Connector not `ACTIVE`; check `AWS::Lambda::NetworkConnector` state and operator role |
| Router returns 403 for a valid user | `tenantId` missing in the access token: pool must be on Essentials/Plus, user needs `custom:tenantId`, and you must send the access token, not the ID token |
| Router returns 409 | Tenant has no approved code yet |
| Router returns 503 on first call (basic) | Cold start took longer than the budget; retry. Check `ProvisionMs` |
| Upload never scanned | EventBridge notifications on the code bucket; rule `OnCodeUpload`; key must match `tenants/*/code/uploads/*.zip` |
| Tenant code gets `AccessDenied` on its own data | Key outside `tenants/<id>/data/`, or using `list_objects_v2` without the prefix |

## Useful commands

```bash
python scripts/tenant_admin.py list
python scripts/tenant_admin.py status --tenant tenant-a
aws lambda-microvms list-microvms --image-identifier <image-arn>
aws logs tail /saas-microvm/tenants/tenant-a --follow
```
