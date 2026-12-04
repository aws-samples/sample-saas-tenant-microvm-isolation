"""Lambda function defaults for every control plane function."""

import subprocess  # nosec B404 - build-time bundling
import sys
from pathlib import Path

import jsii
from aws_cdk import BundlingOptions, Duration, ILocalBundling, RemovalPolicy, Stack
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_sqs as sqs
from constructs import Construct

ROOT = Path(__file__).resolve().parents[2]
CONTROL_PLANE = ROOT / "control_plane"
LAYERS_ID = "Layers"
RUNTIME = lambda_.Runtime.PYTHON_3_14


@jsii.implements(ILocalBundling)
class _LocalPipBundling:
    def try_bundle(self, output_dir: str, *, image, **_kwargs) -> bool:
        req = ROOT / "layers" / "boto3" / "requirements.txt"
        proc = subprocess.run(  # nosec B603 - fixed argv
            [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--quiet",
                "--no-cache-dir",
                "--disable-pip-version-check",
                "-r",
                str(req),
                "-t",
                str(Path(output_dir) / "python"),
            ],
            check=False,
        )
        return proc.returncode == 0


class SharedLayers(Construct):
    """Two layers: pinned boto3/botocore (with lambda-microvms) and ``saas_shared``."""

    def __init__(self, scope: Construct, cid: str) -> None:
        super().__init__(scope, cid)
        self.boto3 = lambda_.LayerVersion(
            self,
            "Boto3",
            description="Pinned boto3/botocore with the lambda-microvms client",
            compatible_runtimes=[RUNTIME],
            compatible_architectures=[lambda_.Architecture.ARM_64],
            code=lambda_.Code.from_asset(
                str(ROOT / "layers" / "boto3"),
                bundling=BundlingOptions(
                    # boto3 and botocore are pure Python, so a local pip
                    # install works on any host. Docker is the fallback.
                    local=_LocalPipBundling(),
                    image=RUNTIME.bundling_image,
                    platform="linux/arm64",
                    command=["bash", "-c", "pip install --no-cache-dir -r requirements.txt -t /asset-output/python"],
                ),
            ),
        )
        self.shared = lambda_.LayerVersion(
            self,
            "Shared",
            description="saas_shared control plane library",
            compatible_runtimes=[RUNTIME],
            compatible_architectures=[lambda_.Architecture.ARM_64],
            code=lambda_.Code.from_asset(str(CONTROL_PLANE / "shared"), exclude=["**/__pycache__", "**/*.pyc"]),
        )

    @property
    def all(self) -> list[lambda_.ILayerVersion]:
        return [self.boto3, self.shared]

    @staticmethod
    def for_stack(scope: Construct) -> SharedLayers:
        """The layers for ``scope``'s stack, created on first use.

        Each stack builds its own copy from the same source instead of
        importing one stack's layers. A cross-stack import pins the layer ARN
        as a CloudFormation export, and an export that's in use can't change,
        so any edit to ``saas_shared`` would otherwise block the deploy.
        """
        stack = Stack.of(scope)
        existing = stack.node.try_find_child(LAYERS_ID)
        if isinstance(existing, SharedLayers):
            return existing
        return SharedLayers(stack, LAYERS_ID)


class PythonFunction(Construct):
    """A Python 3.14 ARM64 function with logs, tracing, KMS, and an async DLQ."""

    def __init__(
        self,
        scope: Construct,
        cid: str,
        *,
        code_dir: str,
        key: kms.IKey,
        environment: dict[str, str] | None = None,
        timeout: Duration = Duration.seconds(30),
        memory_size: int = 512,
        description: str = "",
        log_retention: logs.RetentionDays = logs.RetentionDays.ONE_MONTH,
        reserved_concurrency: int | None = None,
        async_dlq: bool = True,
        extra_files: list[str] | None = None,
    ) -> None:
        super().__init__(scope, cid)
        self.log_group = logs.LogGroup(
            self,
            "Logs",
            retention=log_retention,
            encryption_key=key,
            removal_policy=RemovalPolicy.DESTROY,
        )
        self.dlq = (
            sqs.Queue(
                self,
                "Dlq",
                encryption=sqs.QueueEncryption.KMS,
                encryption_master_key=key,
                enforce_ssl=True,
                retention_period=Duration.days(14),
            )
            if async_dlq
            else None
        )
        self.function = lambda_.Function(
            self,
            "Fn",
            runtime=RUNTIME,
            architecture=lambda_.Architecture.ARM_64,
            handler="handler.handler",
            code=lambda_.Code.from_asset(str(CONTROL_PLANE / code_dir), exclude=["**/__pycache__", "**/*.pyc"]),
            layers=SharedLayers.for_stack(self).all,
            timeout=timeout,
            memory_size=memory_size,
            description=description,
            environment={"POWERTOOLS_SERVICE_NAME": cid, **(environment or {})},
            environment_encryption=key,
            tracing=lambda_.Tracing.ACTIVE,
            log_group=self.log_group,
            logging_format=lambda_.LoggingFormat.JSON,
            dead_letter_queue=self.dlq,
            reserved_concurrent_executions=reserved_concurrency,
        )
        if self.dlq is not None:
            key.grant_encrypt_decrypt(self.function)
