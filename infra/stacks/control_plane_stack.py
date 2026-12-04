"""Control plane: HTTP API, Router, Provisioner, Reconciler, admin and offboarding.

Trust model:

* Only the Router and the Provisioner can mint MicroVM auth tokens.
* Only the Router can assume ``TenantAccessRole``, and only with a
  ``tenantId`` session tag. That role's policies are written with
  ``${aws:PrincipalTag/tenantId}``, so its credentials reach one tenant's
  S3 prefix and secrets.
* IAM scopes MicroVM operations to the image, not the individual MicroVM.
  The Router and the registry decide which MicroVM a tenant reaches.
"""

import json

from aws_cdk import CfnOutput, CustomResource, Duration, Stack
from aws_cdk import aws_apigatewayv2 as apigw
from aws_cdk import aws_apigatewayv2_authorizers as authorizers
from aws_cdk import aws_apigatewayv2_integrations as integrations
from aws_cdk import aws_events as events
from aws_cdk import aws_events_targets as targets
from aws_cdk import aws_iam as iam
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_scheduler as scheduler
from aws_cdk import aws_scheduler_targets as scheduler_targets
from aws_cdk import aws_stepfunctions as sfn
from aws_cdk import aws_stepfunctions_tasks as tasks
from aws_cdk import custom_resources as cr
from constructs import Construct

from infra.config import AppConfig
from infra.constructs.python_function import PythonFunction
from infra.stacks.foundation_stack import FoundationStack
from infra.stacks.identity_stack import IdentityStack
from infra.stacks.network_stack import NetworkStack
from infra.stacks.runtime_image_stack import RuntimeImageStack

EVENT_SOURCE = "saas.microvm.control-plane"


class ControlPlaneStack(Stack):
    def __init__(
        self,
        scope: Construct,
        cid: str,
        *,
        cfg: AppConfig,
        foundation: FoundationStack,
        network: NetworkStack,
        identity: IdentityStack,
        runtime: RuntimeImageStack,
        **kwargs,
    ) -> None:
        super().__init__(scope, cid, **kwargs)
        key = foundation.key
        image_arns = [runtime.image_arn(t.name) for t in cfg.tiers]
        tiers_json = json.dumps(
            {
                t.name: {
                    "imageArn": runtime.image_arn(t.name),
                    "memoryMiB": t.memory_mib,
                    "maxIdleSeconds": t.max_idle_seconds,
                    "suspendedSeconds": t.suspended_seconds,
                    "autoResume": t.auto_resume,
                }
                for t in cfg.tiers
            }
        )
        base_env = {
            "REGISTRY_TABLE": foundation.registry.table_name,
            "EVENT_BUS_NAME": foundation.bus.event_bus_name,
            "APP_PREFIX": cfg.prefix,
            "TIERS_JSON": tiers_json,
            "AUTH_TOKEN_MINUTES": str(cfg.auth_token_minutes),
        }
        tenant_log_groups = f"arn:aws:logs:{self.region}:{self.account}:log-group:/{cfg.prefix}/tenants/*"
        secret_arns = f"arn:aws:secretsmanager:{self.region}:{self.account}:secret:{cfg.prefix}/tenants/*"

        def microvm_policy(*actions: str) -> iam.PolicyStatement:
            return iam.PolicyStatement(actions=[f"lambda:{a}" for a in actions], resources=image_arns)

        # ------------------------------------------------------------------
        # Provisioner
        # ------------------------------------------------------------------
        provisioner = PythonFunction(
            self,
            "Provisioner",
            code_dir="provisioner",
            key=key,
            timeout=Duration.seconds(90),
            memory_size=512,
            description="Starts and rotates tenant MicroVMs",
            environment={
                **base_env,
                "CODE_BUCKET": foundation.code_bucket.bucket_name,
                "DATA_BUCKET": foundation.data_bucket.bucket_name,
                "MICROVM_EXECUTION_ROLE_ARN": runtime.execution_role.role_arn,
                "EGRESS_CONNECTOR_ARN": network.connector_arn,
                "LOGS_KMS_KEY_ARN": key.key_arn,
                "LOG_RETENTION_DAYS": str(cfg.log_retention_days),
                "MAX_DURATION_SECONDS": "28800",
                "LEASE_SECONDS": "120",
            },
        )
        pfn = provisioner.function
        foundation.registry.grant_read_write_data(pfn)
        foundation.bus.grant_put_events_to(pfn)
        # Presigning a GET for an SSE-KMS object needs the signer to hold
        # s3:GetObject and kms:Decrypt itself.
        foundation.code_bucket.grant_read(pfn, "tenants/*/code/approved/*")
        pfn.add_to_role_policy(microvm_policy("RunMicrovm", "GetMicrovm", "GetMicrovmImage", "CreateMicrovmAuthToken", "TerminateMicrovm"))
        pfn.add_to_role_policy(iam.PolicyStatement(actions=["lambda:PassNetworkConnector"], resources=["*"]))
        pfn.add_to_role_policy(
            iam.PolicyStatement(
                actions=["iam:PassRole"],
                resources=[runtime.execution_role.role_arn],
                conditions={"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}},
            )
        )
        pfn.add_to_role_policy(
            iam.PolicyStatement(
                actions=["logs:CreateLogGroup", "logs:PutRetentionPolicy", "logs:TagResource", "logs:TagLogGroup"], resources=[tenant_log_groups]
            )
        )

        events.Rule(
            self,
            "ProvisionOnLifecycle",
            event_bus=foundation.bus,
            description="Start or rotate a tenant MicroVM",
            event_pattern=events.EventPattern(source=[EVENT_SOURCE], detail_type=["TenantCodeApproved", "TenantRotationRequested"]),
            targets=[targets.LambdaFunction(pfn, retry_attempts=2, max_event_age=Duration.hours(1), dead_letter_queue=provisioner.dlq)],
        )

        # ------------------------------------------------------------------
        # Router and TenantAccessRole
        # ------------------------------------------------------------------
        router = PythonFunction(
            self,
            "Router",
            code_dir="router",
            key=key,
            timeout=Duration.seconds(29),
            memory_size=1024,
            description="Authorizes and routes tenant requests to the tenant's MicroVM",
            environment={
                **base_env,
                "PROVISIONER_FUNCTION": pfn.function_name,
                "TENANT_CREDENTIAL_SECONDS": str(cfg.tenant_credential_seconds),
                "MICROVM_TIMEOUT_SECONDS": "25",
            },
            async_dlq=False,
        )
        rfn = router.function
        foundation.registry.grant(rfn, "dynamodb:GetItem", "dynamodb:UpdateItem")
        # Table.grant() with explicit actions adds no KMS permissions, unlike
        # grant_read_data/grant_read_write_data. The registry uses the
        # customer managed key, so GetItem and UpdateItem need it too.
        key.grant(rfn, "kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey")
        foundation.bus.grant_put_events_to(rfn)
        pfn.grant_invoke(rfn)
        rfn.add_to_role_policy(microvm_policy("CreateMicrovmAuthToken", "GetMicrovm"))

        # Trust: only the Router, only with exactly one session tag, tenantId.
        router_principal = iam.SessionTagsPrincipal(
            iam.ArnPrincipal(rfn.role.role_arn).with_conditions(
                {
                    "StringLike": {"aws:RequestTag/tenantId": "?*"},
                    "ForAllValues:StringEquals": {"aws:TagKeys": ["tenantId"]},
                }
            )
        )
        self.tenant_access_role = iam.Role(
            self,
            "TenantAccessRole",
            assumed_by=router_principal,
            description="ABAC role vended per request; scoped by the tenantId session tag",
            max_session_duration=Duration.hours(1),
        )
        data_arn = foundation.data_bucket.bucket_arn
        tag = "${aws:PrincipalTag/tenantId}"
        self.tenant_access_role.add_to_policy(
            iam.PolicyStatement(
                sid="TenantDataObjects",
                actions=["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:GetObjectVersion"],
                resources=[f"{data_arn}/tenants/{tag}/data/*"],
            )
        )
        self.tenant_access_role.add_to_policy(
            iam.PolicyStatement(
                sid="TenantDataList",
                actions=["s3:ListBucket"],
                resources=[data_arn],
                conditions={"StringLike": {"s3:prefix": [f"tenants/{tag}/data/", f"tenants/{tag}/data/*"]}},
            )
        )
        self.tenant_access_role.add_to_policy(
            iam.PolicyStatement(
                sid="TenantSecrets",
                actions=["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"],
                resources=[f"arn:aws:secretsmanager:{self.region}:{self.account}:secret:{cfg.prefix}/tenants/{tag}/*"],
            )
        )
        self.tenant_access_role.add_to_policy(
            iam.PolicyStatement(
                sid="KmsForTenantData",
                actions=["kms:Decrypt", "kms:GenerateDataKey"],
                resources=[key.key_arn],
                conditions={"StringEquals": {"kms:ViaService": f"s3.{self.region}.amazonaws.com"}},
            )
        )
        self.tenant_access_role.add_to_policy(
            iam.PolicyStatement(
                sid="KmsForTenantSecrets",
                actions=["kms:Decrypt"],
                resources=[key.key_arn],
                conditions={
                    "StringEquals": {"kms:ViaService": f"secretsmanager.{self.region}.amazonaws.com"},
                    "StringLike": {
                        "kms:EncryptionContext:SecretARN": f"arn:aws:secretsmanager:{self.region}:{self.account}:secret:{cfg.prefix}/tenants/{tag}/*"
                    },
                },
            )
        )
        rfn.add_to_role_policy(iam.PolicyStatement(actions=["sts:AssumeRole", "sts:TagSession"], resources=[self.tenant_access_role.role_arn]))
        rfn.add_environment("TENANT_ACCESS_ROLE_ARN", self.tenant_access_role.role_arn)

        # ------------------------------------------------------------------
        # Offboarding workflow
        # ------------------------------------------------------------------
        offboarding = PythonFunction(
            self,
            "Offboarding",
            code_dir="offboarding",
            key=key,
            timeout=Duration.minutes(5),
            description="Offboarding workflow steps",
            environment={
                **base_env,
                "CODE_BUCKET": foundation.code_bucket.bucket_name,
                "DATA_BUCKET": foundation.data_bucket.bucket_name,
                "USER_POOL_ID": identity.user_pool.user_pool_id,
                "SECRET_RECOVERY_DAYS": "7",  # nosec B105 - a day count, not a password
            },
            async_dlq=False,
        )
        ofn = offboarding.function
        foundation.registry.grant_read_write_data(ofn)
        foundation.bus.grant_put_events_to(ofn)
        ofn.add_to_role_policy(microvm_policy("TerminateMicrovm", "GetMicrovm"))
        for bucket in (foundation.code_bucket, foundation.data_bucket):
            ofn.add_to_role_policy(
                iam.PolicyStatement(
                    actions=["s3:ListBucket", "s3:ListBucketVersions"], resources=[bucket.bucket_arn], conditions={"StringLike": {"s3:prefix": ["tenants/*"]}}
                )
            )
            ofn.add_to_role_policy(iam.PolicyStatement(actions=["s3:DeleteObject", "s3:DeleteObjectVersion"], resources=[f"{bucket.bucket_arn}/tenants/*"]))
        ofn.add_to_role_policy(iam.PolicyStatement(actions=["secretsmanager:ListSecrets"], resources=["*"]))
        ofn.add_to_role_policy(iam.PolicyStatement(actions=["secretsmanager:DeleteSecret"], resources=[secret_arns]))
        ofn.add_to_role_policy(iam.PolicyStatement(actions=["logs:DeleteLogGroup"], resources=[tenant_log_groups]))
        ofn.add_to_role_policy(
            iam.PolicyStatement(
                actions=["cognito-idp:ListUsers", "cognito-idp:AdminDisableUser", "cognito-idp:AdminUserGlobalSignOut"],
                resources=[identity.user_pool.user_pool_arn],
            )
        )

        def step(name: str) -> tasks.LambdaInvoke:
            t = tasks.LambdaInvoke(
                self,
                name.replace("_", " ").title(),
                lambda_function=ofn,
                payload=sfn.TaskInput.from_object({"step": name, "tenantId.$": "$.tenantId"}),
                result_selector={"value.$": "$.Payload"},
                result_path=f"$.results.{name}",
                retry_on_service_exceptions=True,
            )
            t.add_retry(errors=["States.TaskFailed"], interval=Duration.seconds(5), max_attempts=3, backoff_rate=2)
            return t

        purge = step("purge_s3")
        purge_loop = sfn.Choice(self, "More objects?").when(sfn.Condition.boolean_equals("$.results.purge_s3.value.more", True), purge)
        chain = (
            step("terminate_microvms")
            .next(purge)
            .next(purge_loop.otherwise(step("delete_secrets").next(step("delete_log_group")).next(step("disable_users")).next(step("finalize"))))
        )
        off_logs = logs.LogGroup(self, "OffboardingLogs", retention=logs.RetentionDays.ONE_MONTH, encryption_key=key)
        self.offboarding_sm = sfn.StateMachine(
            self,
            "OffboardingWorkflow",
            state_machine_name=f"{cfg.prefix}-offboarding",
            definition_body=sfn.DefinitionBody.from_chainable(chain),
            timeout=Duration.hours(2),
            tracing_enabled=True,
            logs=sfn.LogOptions(destination=off_logs, level=sfn.LogLevel.ERROR, include_execution_data=False),
        )
        key.grant_encrypt_decrypt(self.offboarding_sm)

        # ------------------------------------------------------------------
        # Tenant API and platform admin API
        # ------------------------------------------------------------------
        tenant_api = PythonFunction(
            self,
            "TenantApi",
            code_dir="tenant_api",
            key=key,
            timeout=Duration.seconds(10),
            description="Tenant admin routes: code uploads and status",
            environment={
                **base_env,
                "CODE_BUCKET": foundation.code_bucket.bucket_name,
                "MAX_CODE_BUNDLE_BYTES": str(cfg.max_code_bundle_mb * 1024 * 1024),
            },
            async_dlq=False,
        )
        tfn = tenant_api.function
        foundation.registry.grant_read_data(tfn)
        foundation.code_bucket.grant_put(tfn, "tenants/*/code/uploads/*")
        key.grant_encrypt_decrypt(tfn)

        admin = PythonFunction(
            self,
            "TenantAdmin",
            code_dir="tenant_admin",
            key=key,
            timeout=Duration.seconds(20),
            description="Platform admin routes: onboard, tier change, suspend, offboard",
            environment={
                **base_env,
                "KMS_KEY_ARN": key.key_arn,
                "OFFBOARDING_STATE_MACHINE_ARN": self.offboarding_sm.state_machine_arn,
            },
            async_dlq=False,
        )
        afn = admin.function
        foundation.registry.grant_read_write_data(afn)
        foundation.bus.grant_put_events_to(afn)
        self.offboarding_sm.grant_start_execution(afn)
        afn.add_to_role_policy(microvm_policy("TerminateMicrovm"))
        afn.add_to_role_policy(iam.PolicyStatement(actions=["secretsmanager:CreateSecret", "secretsmanager:TagResource"], resources=[secret_arns]))
        key.grant(afn, "kms:GenerateDataKey", "kms:Decrypt", "kms:Encrypt")

        # ------------------------------------------------------------------
        # Reconciler (EventBridge Scheduler)
        # ------------------------------------------------------------------
        reconciler = PythonFunction(
            self,
            "Reconciler",
            code_dir="reconciler",
            key=key,
            timeout=Duration.minutes(4),
            description="Syncs the registry with actual MicroVMs; orphans, draining, rotations",
            environment={
                **base_env,
                "ROTATION_LEAD_SECONDS": str(cfg.rotation_lead_minutes * 60),
                "DRAIN_GRACE_SECONDS": str(cfg.drain_grace_seconds),
                "RECONCILE_INTERVAL_SECONDS": str(cfg.reconciler_rate_minutes * 60),
            },
            reserved_concurrency=1,
        )
        cfn = reconciler.function
        foundation.registry.grant_read_write_data(cfn)
        foundation.bus.grant_put_events_to(cfn)
        cfn.add_to_role_policy(microvm_policy("GetMicrovmImage", "TerminateMicrovm", "GetMicrovm"))
        cfn.add_to_role_policy(iam.PolicyStatement(actions=["lambda:ListMicrovms"], resources=["*"]))
        scheduler.Schedule(
            self,
            "ReconcileSchedule",
            description="Run the reconciler",
            schedule=scheduler.ScheduleExpression.rate(Duration.minutes(cfg.reconciler_rate_minutes)),
            target=scheduler_targets.LambdaInvoke(cfn, retry_attempts=0, dead_letter_queue=reconciler.dlq),
        )

        # ------------------------------------------------------------------
        # HTTP API
        # ------------------------------------------------------------------
        authorizer = authorizers.HttpJwtAuthorizer(
            "CognitoJwt",
            identity.issuer,
            jwt_audience=[identity.client.user_pool_client_id],
        )
        self.api = apigw.HttpApi(
            self,
            "Api",
            api_name=f"{cfg.prefix}-api",
            description="Tenant code platform API",
            default_authorizer=authorizer,
            create_default_stage=True,
        )
        routes = [
            ("/tenants/{tenantId}/run", apigw.HttpMethod.POST, rfn),
            ("/tenants/{tenantId}/code-uploads", apigw.HttpMethod.POST, tfn),
            ("/tenants/{tenantId}/status", apigw.HttpMethod.GET, tfn),
            ("/admin/tenants", apigw.HttpMethod.GET, afn),
            ("/admin/tenants", apigw.HttpMethod.POST, afn),
            ("/admin/tenants/{tenantId}", apigw.HttpMethod.PATCH, afn),
            ("/admin/tenants/{tenantId}", apigw.HttpMethod.DELETE, afn),
        ]
        integration_cache: dict[str, integrations.HttpLambdaIntegration] = {}
        for path, method, fn in routes:
            node_id = fn.node.path
            if node_id not in integration_cache:
                integration_cache[node_id] = integrations.HttpLambdaIntegration(f"{fn.node.scope.node.id}Integration", fn)
            self.api.add_routes(path=path, methods=[method], integration=integration_cache[node_id])

        access_logs = logs.LogGroup(self, "ApiAccessLogs", retention=logs.RetentionDays.ONE_MONTH, encryption_key=key)
        stage = self.api.default_stage.node.default_child
        stage.access_log_settings = apigw.CfnStage.AccessLogSettingsProperty(
            destination_arn=access_logs.log_group_arn,
            format=json.dumps(
                {
                    "requestId": "$context.requestId",
                    "ip": "$context.identity.sourceIp",
                    "routeKey": "$context.routeKey",
                    "status": "$context.status",
                    "latency": "$context.responseLatency",
                    "integrationLatency": "$context.integrationLatency",
                    "sub": "$context.authorizer.claims.sub",
                    "tenantId": "$context.authorizer.claims.tenantId",
                    "error": "$context.error.message",
                }
            ),
        )
        stage.default_route_settings = apigw.CfnStage.RouteSettingsProperty(
            throttling_burst_limit=200, throttling_rate_limit=100, detailed_metrics_enabled=True
        )

        # ------------------------------------------------------------------
        # Cleanup on stack delete
        # ------------------------------------------------------------------
        cleanup = PythonFunction(
            self,
            "MicroVmCleanup",
            code_dir="cleanup",
            key=key,
            timeout=Duration.minutes(14),
            description="Terminates sample MicroVMs when the stack is deleted",
            environment={**base_env, "IMAGE_ARNS": json.dumps(image_arns)},
            async_dlq=False,
        )
        cleanup.function.add_to_role_policy(microvm_policy("TerminateMicrovm", "GetMicrovm"))
        cleanup.function.add_to_role_policy(iam.PolicyStatement(actions=["lambda:ListMicrovms"], resources=["*"]))
        provider = cr.Provider(self, "CleanupProvider", on_event_handler=cleanup.function)
        CustomResource(self, "MicroVmCleanupResource", service_token=provider.service_token, resource_type="Custom::MicroVmCleanup")

        self.functions: dict[str, lambda_.IFunction] = {
            "Router": rfn,
            "Provisioner": pfn,
            "Reconciler": cfn,
            "TenantApi": tfn,
            "TenantAdmin": afn,
            "Offboarding": ofn,
        }
        self.dlqs = [provisioner.dlq, reconciler.dlq]

        CfnOutput(self, "ApiUrl", value=self.api.api_endpoint)
        CfnOutput(self, "TenantAccessRoleArn", value=self.tenant_access_role.role_arn)
        CfnOutput(self, "OffboardingStateMachineArn", value=self.offboarding_sm.state_machine_arn)
