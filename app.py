#!/usr/bin/env python3
"""CDK app: untrusted tenant code in isolated AWS Lambda MicroVMs."""

import os

import aws_cdk as cdk
from cdk_nag import AwsSolutionsChecks

from infra import config
from infra.nag_suppressions import apply_suppressions
from infra.stacks.control_plane_stack import ControlPlaneStack
from infra.stacks.foundation_stack import FoundationStack
from infra.stacks.identity_stack import IdentityStack
from infra.stacks.image_pipeline_stack import ImagePipelineStack
from infra.stacks.network_stack import NetworkStack
from infra.stacks.observability_stack import ObservabilityStack
from infra.stacks.runtime_image_stack import RuntimeImageStack
from infra.stacks.supply_chain_stack import SupplyChainStack


def build(app: cdk.App) -> dict[str, cdk.Stack]:
    cfg = config.load(app)
    env = cdk.Environment(
        account=os.environ.get("CDK_DEPLOY_ACCOUNT", os.environ.get("CDK_DEFAULT_ACCOUNT")),
        region=os.environ.get("CDK_DEPLOY_REGION", os.environ.get("CDK_DEFAULT_REGION", "us-east-1")),
    )
    name = lambda s: f"{cfg.prefix.title().replace('-', '')}-{s}"  # noqa: E731

    foundation = FoundationStack(app, name("Foundation"), cfg=cfg, env=env)
    network = NetworkStack(app, name("Network"), cfg=cfg, env=env)
    identity = IdentityStack(app, name("Identity"), cfg=cfg, key=foundation.key, env=env)
    runtime = RuntimeImageStack(app, name("RuntimeImage"), cfg=cfg, key=foundation.key, env=env)
    supply_chain = SupplyChainStack(app, name("SupplyChain"), cfg=cfg, foundation=foundation, env=env)
    control_plane = ControlPlaneStack(
        app,
        name("ControlPlane"),
        cfg=cfg,
        foundation=foundation,
        network=network,
        identity=identity,
        runtime=runtime,
        env=env,
    )
    observability = ObservabilityStack(app, name("Observability"), cfg=cfg, control_plane=control_plane, foundation=foundation, env=env)
    stacks = {
        "foundation": foundation,
        "network": network,
        "identity": identity,
        "runtime": runtime,
        "supply_chain": supply_chain,
        "control_plane": control_plane,
        "observability": observability,
    }
    if cfg.enable_image_pipeline:
        stacks["image_pipeline"] = ImagePipelineStack(app, name("ImagePipeline"), cfg=cfg, runtime=runtime, foundation=foundation, env=env)

    for stack in stacks.values():
        cdk.Tags.of(stack).add("app", cfg.prefix)
        apply_suppressions(stack)
    if app.node.try_get_context("nag") != "false":
        cdk.Validations.of(app).add_plugins(AwsSolutionsChecks(app))
    return stacks


if __name__ == "__main__":
    application = cdk.App()
    build(application)
    application.synth()
