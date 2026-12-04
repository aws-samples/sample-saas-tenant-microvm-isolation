"""Starts a runtime image rebuild when a newer MicroVM base image is available."""

import os

import boto3

from saas_shared import microvms


def latest_available(base_image_arn: str, architecture: str) -> str | None:
    versions = []
    kwargs = {"imageIdentifier": base_image_arn}
    while True:
        resp = microvms.client().list_managed_microvm_image_versions(**kwargs)
        for item in resp.get("items", []):
            archs = {c.get("architecture") for c in item.get("supportedCpuConfigurations", [])}
            if item.get("status") == "AVAILABLE" and (not archs or architecture in archs):
                versions.append(item)
        if not resp.get("nextToken"):
            break
        kwargs["nextToken"] = resp["nextToken"]
    if not versions:
        return None
    versions.sort(key=lambda v: v.get("createdAt") or 0)
    return str(versions[-1]["imageVersion"])


def handler(event, context):
    ssm = boto3.client("ssm")
    current = ssm.get_parameter(Name=os.environ["PARAMETER_NAME"])["Parameter"]["Value"]
    latest = latest_available(os.environ["BASE_IMAGE_ARN"], os.environ.get("ARCHITECTURE", "ARM_64"))
    if not latest or latest == current:
        return {"rebuild": False, "current": current, "latest": latest}
    build = boto3.client("codebuild").start_build(
        projectName=os.environ["PROJECT_NAME"],
        environmentVariablesOverride=[{"name": "BASE_IMAGE_VERSION", "value": latest, "type": "PLAINTEXT"}],
    )
    return {"rebuild": True, "current": current, "latest": latest, "buildId": build["build"]["id"]}
