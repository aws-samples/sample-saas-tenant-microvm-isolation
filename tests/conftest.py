"""Shared test setup: import paths, fake AWS environment, handler loader."""

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "control_plane" / "shared" / "python"))
sys.path.insert(0, str(ROOT / "runtime"))
sys.path.insert(0, str(ROOT))

TIERS = {
    "basic": {
        "imageArn": "arn:aws:lambda:us-east-1:123456789012:microvm-image:saas-microvm-runtime-basic",
        "memoryMiB": 1024,
        "maxIdleSeconds": 300,
        "suspendedSeconds": 3600,
        "autoResume": True,
    },
    "premium": {
        "imageArn": "arn:aws:lambda:us-east-1:123456789012:microvm-image:saas-microvm-runtime-premium",
        "memoryMiB": 4096,
        "maxIdleSeconds": 28800,
        "suspendedSeconds": 0,
        "autoResume": True,
    },
}

os.environ.update(
    {
        "AWS_DEFAULT_REGION": "us-east-1",
        "AWS_REGION": "us-east-1",
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "REGISTRY_TABLE": "TenantRegistry",
        "EVENT_BUS_NAME": "tenant-lifecycle",
        "APP_PREFIX": "saas-microvm",
        "TIERS_JSON": json.dumps(TIERS),
        "CODE_BUCKET": "code-bucket",
        "DATA_BUCKET": "data-bucket",
        "TENANT_ACCESS_ROLE_ARN": "arn:aws:iam::123456789012:role/TenantAccessRole",
        "MICROVM_EXECUTION_ROLE_ARN": "arn:aws:iam::123456789012:role/ExecutionRole",
        "PROVISIONER_FUNCTION": "provisioner",
        "KMS_KEY_ARN": "arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000000",
    }
)


def load_handler(rel: str, name: str | None = None):
    """Import ``control_plane/<rel>/handler.py`` under a unique module name."""
    path = ROOT / "control_plane" / rel / "handler.py"
    mod_name = name or "handler_" + rel.replace("/", "_")
    spec = importlib.util.spec_from_file_location(mod_name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def registry_table():
    """A moto DynamoDB registry table with the state GSI."""
    import boto3
    from moto import mock_aws

    from saas_shared import registry

    with mock_aws():
        ddb = boto3.resource("dynamodb", region_name="us-east-1")
        table = ddb.create_table(
            TableName="TenantRegistry",
            KeySchema=[{"AttributeName": "tenantId", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "tenantId", "AttributeType": "S"},
                {"AttributeName": "state", "AttributeType": "S"},
            ],
            BillingMode="PAY_PER_REQUEST",
            GlobalSecondaryIndexes=[
                {"IndexName": "state-index", "KeySchema": [{"AttributeName": "state", "KeyType": "HASH"}], "Projection": {"ProjectionType": "KEYS_ONLY"}}
            ],
        )
        registry._table = None
        yield table
        registry._table = None


def http_event(route_key: str, tenant_in_path: str | None, claims: dict | None, body: object = None) -> dict:
    method, path = route_key.split(" ", 1)
    event = {
        "routeKey": route_key,
        "rawPath": path.replace("{tenantId}", tenant_in_path or ""),
        "pathParameters": {"tenantId": tenant_in_path} if tenant_in_path is not None else {},
        "requestContext": {"http": {"method": method}},
        "body": json.dumps(body) if body is not None else None,
        "isBase64Encoded": False,
    }
    if claims is not None:
        event["requestContext"]["authorizer"] = {"jwt": {"claims": claims}}
    return event


def claims_for(tenant_id: str | None, groups: str = "[tenant-user]", token_use: str = "access") -> dict:
    c = {"sub": "user-1", "token_use": token_use, "cognito:groups": groups}
    if tenant_id is not None:
        c["tenantId"] = tenant_id
    return c


class FakeContext:
    aws_request_id = "req-0001"

    def __init__(self, remaining_ms: int = 29000) -> None:
        self._remaining = remaining_ms

    def get_remaining_time_in_millis(self) -> int:
        return self._remaining
