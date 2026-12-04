"""Code supply chain: validate and scan every uploaded tenant bundle.

S3 ``Object Created`` (``tenants/*/code/uploads/*.zip``) -> Step Functions:

1. Validate archive (Lambda): key, tenant, SHA-256, zip structure, manifest
2. Security scan (CodeBuild): Bandit, Semgrep platform rules, Amazon Inspector
   SBOM scan. Skipped if validation failed.
3. Record result (Lambda): approve (copy to ``approved/``) or reject, then
   publish ``TenantCodeApproved`` or ``TenantCodeRejected``.
"""

from aws_cdk import Duration, Stack
from aws_cdk import aws_codebuild as codebuild
from aws_cdk import aws_events as events
from aws_cdk import aws_events_targets as targets
from aws_cdk import aws_iam as iam
from aws_cdk import aws_logs as logs
from aws_cdk import aws_s3_assets as s3_assets
from aws_cdk import aws_stepfunctions as sfn
from aws_cdk import aws_stepfunctions_tasks as tasks
from constructs import Construct

from infra.config import AppConfig
from infra.constructs.python_function import CONTROL_PLANE, PythonFunction
from infra.stacks.foundation_stack import FoundationStack


class SupplyChainStack(Stack):
    def __init__(self, scope: Construct, cid: str, *, cfg: AppConfig, foundation: FoundationStack, **kwargs) -> None:
        super().__init__(scope, cid, **kwargs)
        key = foundation.key
        code_bucket = foundation.code_bucket
        max_bytes = str(cfg.max_code_bundle_mb * 1024 * 1024)
        common_env = {
            "REGISTRY_TABLE": foundation.registry.table_name,
            "EVENT_BUS_NAME": foundation.bus.event_bus_name,
            "APP_PREFIX": cfg.prefix,
            "KMS_KEY_ARN": key.key_arn,
            "MAX_CODE_BUNDLE_BYTES": max_bytes,
        }

        validate = PythonFunction(
            self,
            "ValidateArchive",
            code_dir="scan/validate_archive",
            key=key,
            environment=common_env,
            timeout=Duration.minutes(2),
            memory_size=1024,
            description="Validates uploaded tenant code bundles (never executes them)",
            async_dlq=False,
        )
        validate.function.add_environment("MAX_UNCOMPRESSED_BYTES", str(200 * 1024 * 1024))
        code_bucket.grant_read(validate.function, "tenants/*/code/uploads/*")
        foundation.registry.grant_read_write_data(validate.function)

        record = PythonFunction(
            self,
            "RecordResult",
            code_dir="scan/record_result",
            key=key,
            environment=common_env,
            timeout=Duration.seconds(60),
            description="Records the scan verdict and publishes the lifecycle event",
            async_dlq=False,
        )
        code_bucket.grant_read(record.function, "tenants/*/code/uploads/*")
        code_bucket.grant_read(record.function, "tenants/*/code/reports/*")
        code_bucket.grant_put(record.function, "tenants/*/code/approved/*")
        key.grant_encrypt_decrypt(record.function)
        foundation.registry.grant_read_write_data(record.function)
        foundation.bus.grant_put_events_to(record.function)

        # --- CodeBuild scanner ---------------------------------------------
        scanner_src = s3_assets.Asset(self, "ScannerSource", path=str(CONTROL_PLANE / "scan" / "codebuild"))
        build_logs = logs.LogGroup(self, "ScanBuildLogs", retention=logs.RetentionDays.ONE_MONTH, encryption_key=key)
        project = codebuild.Project(
            self,
            "Scanner",
            project_name=f"{cfg.prefix}-tenant-code-scan",
            description="Static analysis and SBOM vulnerability scan of tenant code bundles",
            source=codebuild.Source.s3(bucket=scanner_src.bucket, path=scanner_src.s3_object_key),
            environment=codebuild.BuildEnvironment(
                build_image=codebuild.LinuxArmBuildImage.AMAZON_LINUX_2023_STANDARD_3_0,
                compute_type=codebuild.ComputeType.LARGE,
                privileged=False,
            ),
            encryption_key=key,
            timeout=Duration.minutes(20),
            logging=codebuild.LoggingOptions(cloud_watch=codebuild.CloudWatchLoggingOptions(log_group=build_logs)),
        )
        scanner_src.grant_read(project)
        code_bucket.grant_read(project, "tenants/*/code/uploads/*")
        code_bucket.grant_put(project, "tenants/*/code/reports/*")
        key.grant_encrypt_decrypt(project)
        project.add_to_role_policy(iam.PolicyStatement(actions=["inspector-scan:ScanSbom"], resources=["*"]))

        # --- Workflow ------------------------------------------------------
        validate_task = tasks.LambdaInvoke(
            self,
            "Validate archive",
            lambda_function=validate.function,
            payload=sfn.TaskInput.from_json_path_at("$"),
            result_selector={"value.$": "$.Payload"},
            result_path="$.validationResult",
            retry_on_service_exceptions=True,
        )
        unwrap = sfn.Pass(self, "Unwrap", parameters={"validation.$": "$.validationResult.value", "scanError": False})
        scan_task = tasks.CodeBuildStartBuild(
            self,
            "Security scan",
            project=project,
            integration_pattern=sfn.IntegrationPattern.RUN_JOB,
            environment_variables_override={
                "SOURCE_BUCKET": codebuild.BuildEnvironmentVariable(value=sfn.JsonPath.string_at("$.validation.bucket")),
                "SOURCE_KEY": codebuild.BuildEnvironmentVariable(value=sfn.JsonPath.string_at("$.validation.key")),
                "SOURCE_VERSION_ID": codebuild.BuildEnvironmentVariable(value=sfn.JsonPath.string_at("$.validation.versionId")),
                "REPORT_KEY": codebuild.BuildEnvironmentVariable(value=sfn.JsonPath.string_at("$.validation.reportKey")),
            },
            result_path=sfn.JsonPath.DISCARD,
        )
        record_task = tasks.LambdaInvoke(
            self,
            "Record result",
            lambda_function=record.function,
            payload=sfn.TaskInput.from_object({"validation.$": "$.validation", "scanError.$": "$.scanError"}),
            result_selector={"value.$": "$.Payload"},
            result_path="$.record",
            retry_on_service_exceptions=True,
        )
        scan_task.add_catch(
            sfn.Pass(self, "Scan failed", result=sfn.Result.from_boolean(True), result_path="$.scanError").next(record_task),
            result_path="$.scanFailure",
        )
        definition = validate_task.next(unwrap).next(
            sfn.Choice(self, "Valid?").when(sfn.Condition.boolean_equals("$.validation.valid", True), scan_task.next(record_task)).otherwise(record_task)
        )
        sm_logs = logs.LogGroup(self, "ScanWorkflowLogs", retention=logs.RetentionDays.ONE_MONTH, encryption_key=key)
        self.state_machine = sfn.StateMachine(
            self,
            "CodeScanWorkflow",
            state_machine_name=f"{cfg.prefix}-code-scan",
            definition_body=sfn.DefinitionBody.from_chainable(definition),
            timeout=Duration.minutes(30),
            tracing_enabled=True,
            logs=sfn.LogOptions(destination=sm_logs, level=sfn.LogLevel.ERROR, include_execution_data=False),
        )
        key.grant_encrypt_decrypt(self.state_machine)

        events.Rule(
            self,
            "OnCodeUpload",
            description="Start the scan workflow for each uploaded tenant code bundle",
            event_pattern=events.EventPattern(
                source=["aws.s3"],
                detail_type=["Object Created"],
                detail={
                    "bucket": {"name": [code_bucket.bucket_name]},
                    "object": {"key": events.Match.wildcard("tenants/*/code/uploads/*.zip")},
                },
            ),
            targets=[targets.SfnStateMachine(self.state_machine)],
        )
        self.validate_fn = validate.function
        self.record_fn = record.function
