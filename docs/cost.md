# Cost drivers

Check current prices on the AWS pricing pages before you deploy. The sample's main cost drivers are:

| Item | Driver | How the sample limits it |
|------|--------|--------------------------|
| Lambda MicroVMs, running | Baseline size × running seconds, plus usage above baseline | Basic tier suspends after 5 idle minutes; only tenants with approved code get a MicroVM |
| Lambda MicroVMs, suspended | Snapshot storage while suspended | Basic tier terminates after 1 hour suspended |
| Premium tier | 4 GB baseline running continuously, replaced every ~7.5 hours | Use for the tenants that need it |
| Secrets Manager interface endpoint | Hourly per AZ (2 AZs) plus data | One endpoint only; S3 uses a free gateway endpoint |
| `allowlist` egress mode | Network Firewall endpoint hourly + data processed, NAT gateway hourly + data | Off by default; one of each |
| Cognito Essentials | Per monthly active user | Demo creates 7 users |
| CodeBuild scans | Build minutes per upload (ARM, large) | Runs only on upload |
| KMS | One key + requests | S3 bucket keys reduce requests |
| CloudWatch | Logs ingestion, EMF metrics (custom metrics with `TenantId` dimension), alarms, dashboard | 30-day retention; per-tenant dimensions scale with tenant count |

## Per-tenant showback

MicroVMs don't take tags, so Cost Explorer can split cost by **tier** (image tags) but not by tenant. The Reconciler emits `RunningBaselineGbSeconds` per tenant every run (running time × baseline GiB). Multiply by the published per-GB-second rate for an estimate. It doesn't include usage above the baseline. Check whether CloudWatch publishes per-MicroVM usage metrics in your Region to include that part.

## Clean up

```bash
make destroy
```

The `MicroVmCleanup` custom resource terminates all MicroVMs from the sample's images before the images are deleted. Buckets are emptied and deleted unless you deployed with `-c retainData=true`.
