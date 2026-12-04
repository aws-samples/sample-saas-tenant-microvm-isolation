"""CloudFormation custom resource: newest AVAILABLE MicroVM base image version.

``AWS::Lambda::MicrovmImage`` requires ``BaseImageVersion``. When the
``baseImageVersion`` context value isn't set, this resource looks up the
newest ``AVAILABLE`` version of the managed base image that supports the
configured architecture. It only runs when its properties change, so a
redeploy doesn't silently rebuild the images on a newer base image. Use the
image pipeline (or ``-c baseImageVersion=...``) to move forward on purpose.
"""

from saas_shared import microvms


def latest_available(base_image_arn: str, architecture: str) -> str:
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
        raise RuntimeError(f"no AVAILABLE base image version for {architecture}")
    versions.sort(key=lambda v: str(v.get("createdAt") or ""))
    return str(versions[-1]["imageVersion"])


def handler(event, context):
    props = event.get("ResourceProperties", {})
    if event["RequestType"] == "Delete":
        return {"PhysicalResourceId": event.get("PhysicalResourceId", "base-image-version")}
    version = latest_available(props["BaseImageArn"], props.get("Architecture", "ARM_64"))
    return {"PhysicalResourceId": f"base-image-version-{version}", "Data": {"Version": version}}
