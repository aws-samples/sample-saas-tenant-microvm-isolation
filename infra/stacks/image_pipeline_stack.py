"""Optional: rebuild the tenant runtime images when Lambda publishes a new base image.

Enable with ``-c enableImagePipeline=true``.

A weekly Lambda function compares the newest ``AVAILABLE`` version of the
managed ``al2023-1`` base image with the version recorded in SSM Parameter
Store. When they differ it starts a CodeBuild project that runs
``cdk deploy <RuntimeImage stack> -c baseImageVersion=<new>``. CloudFormation
stays the owner of the images, so there is no drift. After the new image
version is active, the Reconciler rotates tenants onto it in batches.
"""

from aws_cdk import Duration, Stack
from aws_cdk import aws_codebuild as codebuild
from aws_cdk import aws_iam as iam
from aws_cdk import aws_s3_assets as s3_assets
from aws_cdk import aws_scheduler as scheduler
from aws_cdk import aws_scheduler_targets as scheduler_targets
from aws_cdk import aws_ssm as ssm
from constructs import Construct

from infra.config import AppConfig
from infra.constructs.python_function import ROOT, PythonFunction
from infra.stacks.foundation_stack import FoundationStack
from infra.stacks.runtime_image_stack import RuntimeImageStack


class ImagePipelineStack(Stack):
    def __init__(self, scope: Construct, cid: str, *, cfg: AppConfig, runtime: RuntimeImageStack, foundation: FoundationStack, **kwargs) -> None:
        super().__init__(scope, cid, **kwargs)
        param = ssm.StringParameter(
            self,
            "BaseImageVersion",
            parameter_name=f"/{cfg.prefix}/base-image-version",
            string_value=cfg.base_image_version or "unset",
            description="MicroVM base image version the runtime images were last built on",
        )

        source = s3_assets.Asset(
            self,
            "RepoSource",
            path=str(ROOT),
            # Keep local-only files out of the uploaded source: build output,
            # dependencies, and .demo-users.json (demo passwords).
            exclude=[
                ".venv",
                "node_modules",
                "cdk.out",
                "cdk.out.*",
                "cdk.context.json",
                ".git",
                "**/__pycache__",
                "tests",
                "docs",
                "*.md",
                ".pytest_cache",
                ".ruff_cache",
                ".demo-users.json",
                "*.zip",
                ".DS_Store",
            ],
        )
        project = codebuild.Project(
            self,
            "RebuildImages",
            project_name=f"{cfg.prefix}-rebuild-runtime-images",
            source=codebuild.Source.s3(bucket=source.bucket, path=source.s3_object_key),
            environment=codebuild.BuildEnvironment(build_image=codebuild.LinuxArmBuildImage.AMAZON_LINUX_2023_STANDARD_3_0),
            encryption_key=foundation.key,
            timeout=Duration.minutes(60),
            build_spec=codebuild.BuildSpec.from_object(
                {
                    "version": "0.2",
                    "phases": {
                        "install": {
                            "commands": [
                                "npm install -g aws-cdk",
                                "python3 -m venv .venv && .venv/bin/pip install -q -r requirements.txt",
                            ]
                        },
                        "build": {
                            "commands": [
                                f"npx cdk deploy {runtime.stack_name} --exclusively --require-approval never -c baseImageVersion=$BASE_IMAGE_VERSION",
                                f"aws ssm put-parameter --name {param.parameter_name} --value $BASE_IMAGE_VERSION --overwrite",
                            ]
                        },
                    },
                }
            ),
        )
        source.grant_read(project)
        param.grant_write(project)
        project.add_to_role_policy(
            iam.PolicyStatement(
                actions=["sts:AssumeRole"],
                resources=[
                    f"arn:aws:iam::{self.account}:role/cdk-*-deploy-role-{self.account}-{self.region}",
                    f"arn:aws:iam::{self.account}:role/cdk-*-file-publishing-role-{self.account}-{self.region}",
                    f"arn:aws:iam::{self.account}:role/cdk-*-lookup-role-{self.account}-{self.region}",
                ],
            )
        )

        watcher = PythonFunction(
            self,
            "BaseImageWatcher",
            code_dir="image_watcher",
            key=foundation.key,
            timeout=Duration.seconds(60),
            description="Starts an image rebuild when a new MicroVM base image is available",
            environment={
                "PARAMETER_NAME": param.parameter_name,
                "PROJECT_NAME": project.project_name,
                "BASE_IMAGE_ARN": f"arn:aws:lambda:{self.region}:aws:microvm-image:al2023-1",
                "ARCHITECTURE": cfg.architecture,
            },
        )
        param.grant_read(watcher.function)
        watcher.function.add_to_role_policy(iam.PolicyStatement(actions=["codebuild:StartBuild"], resources=[project.project_arn]))
        watcher.function.add_to_role_policy(iam.PolicyStatement(actions=["lambda:ListManagedMicrovmImageVersions"], resources=["*"]))
        scheduler.Schedule(
            self,
            "Weekly",
            schedule=scheduler.ScheduleExpression.rate(Duration.days(7)),
            target=scheduler_targets.LambdaInvoke(watcher.function, retry_attempts=0),
            description="Check for a new MicroVM base image",
        )
