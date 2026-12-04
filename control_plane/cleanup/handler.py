"""CloudFormation custom resource: terminate the sample's MicroVMs on stack delete.

CloudFormation doesn't know about MicroVMs started by the Provisioner, and a
MicroVM image can't be deleted while MicroVMs from it still exist. On Delete,
this terminates every MicroVM from the sample's images and waits until they
are gone. Create and Update do nothing.
"""

import json
import os
import time

from saas_shared import microvms


def on_event(event, context):
    if event["RequestType"] != "Delete":
        return {"PhysicalResourceId": event.get("PhysicalResourceId") or "microvm-cleanup"}
    image_arns = json.loads(os.environ["IMAGE_ARNS"])
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        live = []
        for arn in image_arns:
            try:
                live += [vm for vm in microvms.list_microvms(arn) if vm.get("state") != microvms.TERMINATED]
            except microvms.client().exceptions.ResourceNotFoundException:
                continue
        if not live:
            break
        for vm in live:
            if vm.get("state") != microvms.TERMINATING:
                microvms.terminate(vm["microvmId"])
        time.sleep(10)
    return {"PhysicalResourceId": event["PhysicalResourceId"]}


handler = on_event
