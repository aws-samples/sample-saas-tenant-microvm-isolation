# Tenant code contract

What a tenant uploads, and what the platform gives that code at run time.

## Bundle

A zip file with `manifest.json` at the root:

```json
{ "runtime": "python3.14", "entrypoint": "handler.handle", "timeoutSeconds": 10 }
```

| Field | Rule |
|-------|------|
| `runtime` | `python3.14` (the only runtime in the sample) |
| `entrypoint` | `module.function`; the module must be in the zip |
| `timeoutSeconds` | 1–20. The Router's 25-second budget sits inside the HTTP API's 30-second limit |

Limits checked before the scan: 50 MB compressed, 200 MB uncompressed, 2,000 files. No absolute paths, no `..`, no symlinks. The bytes must match the SHA-256 declared when the upload URL was issued.

Architecture: **ARM64**. Any native wheels you vendor must be built for `manylinux_*_aarch64`.

## Handler

```python
def handle(event: dict, context: dict) -> dict: ...
```

- `event` is the JSON body of `POST /tenants/{tenantId}/run`.
- `context` has `tenantId`, `requestId`, `deadlineMs`, and `remainingMs()`.
- Return anything JSON-serializable. Raised exceptions come back to the caller as `502` with `detail: "<Type>: <message>"`.

## Environment

| Variable | Value |
|----------|-------|
| `TENANT_ID` | Your tenant ID |
| `TENANT_DATA_BUCKET`, `TENANT_DATA_PREFIX` | Your S3 location: `tenants/<id>/data/` |
| `TENANT_SECRET_PREFIX` | Your Secrets Manager path: `<prefix>/tenants/<id>/` |
| `AWS_REGION` | Deployment Region |

AWS SDKs pick up credentials automatically (container credential provider on a loopback address). The credentials expire after 15 minutes, are refreshed with each request, and can only:

- read, write, delete, and list objects under `tenants/<id>/data/` in the data bucket
- read secrets under `<prefix>/tenants/<id>/`

Your module is imported when the MicroVM starts, before any request has brought credentials. Creating clients at module level is fine (`s3 = boto3.client("s3")`), and those clients use each request's credentials. Don't make AWS calls at import time or from background threads outside a request. They fail with `Credentials were refreshed, but the refreshed credentials are still expired`.

`boto3` is provided by the platform. Vendor any other dependencies in the zip. There is no internet access in the default `isolated` mode, so you can't `pip install` at run time.

## What is not allowed

The scanner rejects bundles that start processes or shells, use `eval`/`exec`/`compile`, load native libraries with `ctypes`/`cffi`, use unsafe deserialization (`pickle`, `marshal`, `yaml.load`), reference link-local metadata addresses, or have high-severity Bandit findings or critical CVEs in dependencies. The scan is a hygiene check. Isolation doesn't depend on it.

## State

A MicroVM lives at most 8 hours and is replaced on every code update, tier change, or image patch. Basic-tier MicroVMs also suspend after 5 idle minutes and terminate after an hour suspended. Keep durable state in your S3 prefix, not in memory or on local disk (`/tenant/work` is scratch space).
