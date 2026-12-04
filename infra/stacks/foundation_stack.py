"""KMS key, S3 buckets, tenant registry, and the lifecycle event bus."""

from aws_cdk import CfnOutput, Duration, RemovalPolicy, Stack
from aws_cdk import aws_dynamodb as ddb
from aws_cdk import aws_events as events
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_s3 as s3
from constructs import Construct

from infra.config import AppConfig


class FoundationStack(Stack):
    def __init__(self, scope: Construct, cid: str, *, cfg: AppConfig, **kwargs) -> None:
        super().__init__(scope, cid, **kwargs)
        removal = RemovalPolicy.RETAIN if self.node.try_get_context("retainData") else RemovalPolicy.DESTROY
        auto_delete = removal == RemovalPolicy.DESTROY

        self.key = kms.Key(
            self,
            "Key",
            alias=f"alias/{cfg.prefix}",
            description="Encrypts tenant code, data, secrets, registry, queues, and logs",
            enable_key_rotation=True,
            removal_policy=removal,
        )
        # CloudWatch Logs needs explicit permission to use the key for log groups.
        self.key.add_to_resource_policy(
            iam.PolicyStatement(
                principals=[iam.ServicePrincipal(f"logs.{self.region}.amazonaws.com")],
                actions=["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"],
                resources=["*"],
                conditions={"ArnLike": {"kms:EncryptionContext:aws:logs:arn": f"arn:aws:logs:{self.region}:{self.account}:log-group:*"}},
            )
        )

        self.access_logs = s3.Bucket(
            self,
            "AccessLogs",
            encryption=s3.BucketEncryption.S3_MANAGED,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            enforce_ssl=True,
            object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED,
            lifecycle_rules=[s3.LifecycleRule(expiration=Duration.days(90))],
            removal_policy=removal,
            auto_delete_objects=auto_delete,
        )

        common = dict(
            encryption=s3.BucketEncryption.KMS,
            encryption_key=self.key,
            bucket_key_enabled=True,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            enforce_ssl=True,
            versioned=True,
            object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED,
            server_access_logs_bucket=self.access_logs,
            removal_policy=removal,
            auto_delete_objects=auto_delete,
        )
        self.code_bucket = s3.Bucket(
            self,
            "TenantCode",
            server_access_logs_prefix="tenant-code/",
            event_bridge_enabled=True,
            lifecycle_rules=[
                s3.LifecycleRule(id="noncurrent", noncurrent_version_expiration=Duration.days(30)),
                s3.LifecycleRule(id="abort-mpu", abort_incomplete_multipart_upload_after=Duration.days(1)),
            ],
            **common,
        )
        self.data_bucket = s3.Bucket(
            self,
            "TenantData",
            server_access_logs_prefix="tenant-data/",
            lifecycle_rules=[
                s3.LifecycleRule(id="noncurrent", noncurrent_version_expiration=Duration.days(30)),
                s3.LifecycleRule(id="abort-mpu", abort_incomplete_multipart_upload_after=Duration.days(1)),
            ],
            **common,
        )

        self.registry = ddb.TableV2(
            self,
            "TenantRegistry",
            partition_key=ddb.Attribute(name="tenantId", type=ddb.AttributeType.STRING),
            billing=ddb.Billing.on_demand(),
            encryption=ddb.TableEncryptionV2.customer_managed_key(self.key),
            point_in_time_recovery_specification=ddb.PointInTimeRecoverySpecification(point_in_time_recovery_enabled=True),
            deletion_protection=removal == RemovalPolicy.RETAIN,
            removal_policy=removal,
            global_secondary_indexes=[
                ddb.GlobalSecondaryIndexPropsV2(
                    index_name="state-index",
                    partition_key=ddb.Attribute(name="state", type=ddb.AttributeType.STRING),
                    projection_type=ddb.ProjectionType.KEYS_ONLY,
                )
            ],
        )

        self.bus = events.EventBus(self, "LifecycleBus", event_bus_name=f"{cfg.prefix}-tenant-lifecycle")

        CfnOutput(self, "CodeBucketName", value=self.code_bucket.bucket_name)
        CfnOutput(self, "DataBucketName", value=self.data_bucket.bucket_name)
        CfnOutput(self, "RegistryTableName", value=self.registry.table_name)
        CfnOutput(self, "EventBusName", value=self.bus.event_bus_name)
        CfnOutput(self, "KeyArn", value=self.key.key_arn)
