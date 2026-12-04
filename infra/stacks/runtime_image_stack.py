"""MicroVM images: one per tier, all built from the same ``runtime/`` artifact.

Sizing is a property of the image (``resources.minimumMemoryInMiB``), not of
``RunMicrovm``, so each tier is its own image. Any change under ``runtime/``
changes the asset hash, which changes ``codeArtifact.uri`` and makes
CloudFormation build a new image version.
"""

from aws_cdk import CfnOutput, CfnTag, CustomResource, Duration, RemovalPolicy, Stack
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_s3_assets as s3_assets
from aws_cdk import custom_resources as cr
from constructs import Construct

from infra.config import AppConfig
from infra.constructs.python_function import ROOT, PythonFunction

HOOK_PORT = 9000


class RuntimeImageStack(Stack):
    def __init__(self, scope: Construct, cid: str, *, cfg: AppConfig, key: kms.IKey, **kwargs) -> None:
        super().__init__(scope, cid, **kwargs)
        lambda_principal = iam.ServicePrincipal("lambda.amazonaws.com", conditions={"StringEquals": {"aws:SourceAccount": self.account}})

        self.build_role = iam.Role(self, "BuildRole", assumed_by=lambda_principal, description="Lambda MicroVM image builds")
        # Shared by every tenant MicroVM, so it must grant nothing tenant-specific.
        # Tenant data access comes only from the per-request ABAC credentials.
        self.execution_role = iam.Role(self, "ExecutionRole", assumed_by=lambda_principal, description="Tenant MicroVM runtime: logs only")
        self.execution_role.add_to_policy(
            iam.PolicyStatement(
                sid="WriteTenantLogs",
                actions=["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
                resources=[f"arn:aws:logs:{self.region}:{self.account}:log-group:/{cfg.prefix}/tenants/*"],
            )
        )

        asset = s3_assets.Asset(self, "RuntimeArtifact", path=str(ROOT / "runtime"), exclude=["**/__pycache__", "**/*.pyc", ".pytest_cache"])
        asset.grant_read(self.build_role)

        base_image_arn = f"arn:aws:lambda:{self.region}:aws:microvm-image:al2023-1"
        # Build-time egress only (microdnf and pip in the Dockerfile). Tenant
        # MicroVMs get the VPC egress connector at run time instead.
        build_egress = f"arn:aws:lambda:{self.region}:aws:network-connector:aws-network-connector:INTERNET_EGRESS"
        base_image_version = cfg.base_image_version or self._lookup_base_image_version(base_image_arn, cfg, key)
        self.images: dict[str, lambda_.CfnMicrovmImage] = {}
        for tier in cfg.tiers:
            log_group = logs.LogGroup(
                self,
                f"{tier.name.title()}BuildLogs",
                log_group_name=f"/{cfg.prefix}/microvm-images/{tier.name}",
                retention=logs.RetentionDays.ONE_MONTH,
                removal_policy=RemovalPolicy.DESTROY,
            )
            log_group.grant_write(self.build_role)
            image = lambda_.CfnMicrovmImage(
                self,
                f"{tier.name.title()}Image",
                name=f"{cfg.prefix}-runtime-{tier.name}",
                description=f"Tenant runtime, {tier.name} tier, {tier.memory_mib} MiB baseline",
                base_image_arn=base_image_arn,
                base_image_version=base_image_version,
                build_role_arn=self.build_role.role_arn,
                code_artifact=lambda_.CfnMicrovmImage.CodeArtifactProperty(uri=asset.s3_object_url),
                cpu_configurations=[lambda_.CfnMicrovmImage.CpuConfigurationProperty(architecture=cfg.architecture)],
                resources=[lambda_.CfnMicrovmImage.ResourcesProperty(minimum_memory_in_mib=tier.memory_mib)],
                hooks=lambda_.CfnMicrovmImage.HooksProperty(
                    port=HOOK_PORT,
                    microvm_image_hooks=lambda_.CfnMicrovmImage.MicrovmImageHooksProperty(
                        ready="ENABLED", ready_timeout_in_seconds=300, validate="ENABLED", validate_timeout_in_seconds=300
                    ),
                    microvm_hooks=lambda_.CfnMicrovmImage.MicrovmHooksProperty(
                        run="ENABLED",
                        run_timeout_in_seconds=60,
                        resume="ENABLED",
                        resume_timeout_in_seconds=10,
                        suspend="ENABLED",
                        suspend_timeout_in_seconds=10,
                        terminate="ENABLED",
                        terminate_timeout_in_seconds=10,
                    ),
                ),
                logging=lambda_.CfnMicrovmImage.LoggingProperty(
                    cloud_watch=lambda_.CfnMicrovmImage.CloudWatchLoggingProperty(log_group=log_group.log_group_name)
                ),
                additional_os_capabilities=[],
                egress_network_connectors=[build_egress],
                environment_variables=[
                    lambda_.CfnMicrovmImage.EnvironmentVariableProperty(key="RUNTIME_TIER", value=tier.name),
                    lambda_.CfnMicrovmImage.EnvironmentVariableProperty(key="RUNTIME_PREFIX", value=cfg.prefix),
                ],
                tags=[CfnTag(key="tier", value=tier.name), CfnTag(key="app", value=cfg.prefix)],
            )
            image.node.add_dependency(self.build_role)
            image.node.add_dependency(log_group)
            self.images[tier.name] = image
            CfnOutput(self, f"{tier.name.title()}ImageArn", value=image.attr_image_arn)

        CfnOutput(self, "ExecutionRoleArn", value=self.execution_role.role_arn)

    def _lookup_base_image_version(self, base_image_arn: str, cfg: AppConfig, key: kms.IKey) -> str:
        lookup = PythonFunction(
            self,
            "BaseImageLookup",
            code_dir="base_image_lookup",
            key=key,
            timeout=Duration.seconds(60),
            description="Resolves the newest AVAILABLE MicroVM base image version",
            async_dlq=False,
        )
        lookup.function.add_to_role_policy(iam.PolicyStatement(actions=["lambda:ListManagedMicrovmImageVersions"], resources=["*"]))
        provider = cr.Provider(self, "BaseImageLookupProvider", on_event_handler=lookup.function)
        resource = CustomResource(
            self,
            "BaseImageVersion",
            service_token=provider.service_token,
            resource_type="Custom::MicrovmBaseImageVersion",
            properties={"BaseImageArn": base_image_arn, "Architecture": cfg.architecture},
        )
        return resource.get_att_string("Version")

    def image_arn(self, tier: str) -> str:
        return self.images[tier].attr_image_arn
