"""Cognito user pool: tenant identity for the control plane."""

from aws_cdk import CfnOutput, Duration, RemovalPolicy, Stack
from aws_cdk import aws_cognito as cognito
from aws_cdk import aws_kms as kms
from constructs import Construct

from infra.config import AppConfig
from infra.constructs.python_function import PythonFunction

GROUPS = {
    "platform-admin": "Operators of the SaaS platform. No tenant ID.",
    "tenant-admin": "Manages one tenant's code and status.",
    "tenant-user": "Invokes one tenant's code.",
}


class IdentityStack(Stack):
    def __init__(self, scope: Construct, cid: str, *, cfg: AppConfig, key: kms.IKey, **kwargs) -> None:
        super().__init__(scope, cid, **kwargs)

        self.user_pool = cognito.UserPool(
            self,
            "UserPool",
            user_pool_name=f"{cfg.prefix}-users",
            self_sign_up_enabled=False,  # accounts are created by the platform
            sign_in_aliases=cognito.SignInAliases(email=True),
            standard_attributes=cognito.StandardAttributes(email=cognito.StandardAttribute(required=True, mutable=True)),
            custom_attributes={
                # Immutable: once set at user creation it can never change.
                "tenantId": cognito.StringAttribute(min_len=3, max_len=32, mutable=False),
            },
            password_policy=cognito.PasswordPolicy(min_length=14, require_digits=True, require_lowercase=True, require_uppercase=True, require_symbols=True),
            mfa=cognito.Mfa.OPTIONAL,
            mfa_second_factor=cognito.MfaSecondFactor(sms=False, otp=True),
            account_recovery=cognito.AccountRecovery.EMAIL_ONLY,
            # Access token customization (pre token generation V2) requires Essentials or Plus.
            feature_plan=cognito.FeaturePlan.ESSENTIALS,
            deletion_protection=False,
            removal_policy=RemovalPolicy.DESTROY,
        )

        pre_token = PythonFunction(
            self,
            "PreTokenGeneration",
            code_dir="pre_token_generation",
            key=key,
            timeout=Duration.seconds(5),
            memory_size=256,
            description="Adds the tenantId claim to access tokens",
            async_dlq=False,
        )
        self.user_pool.add_trigger(
            cognito.UserPoolOperation.PRE_TOKEN_GENERATION_CONFIG,
            pre_token.function,
            cognito.LambdaVersion.V2_0,
        )

        for name, description in GROUPS.items():
            cognito.CfnUserPoolGroup(self, f"Group-{name}", user_pool_id=self.user_pool.user_pool_id, group_name=name, description=description)

        # The tenantId attribute is readable but not writable by the client,
        # so users can't move themselves into another tenant.
        read_attrs = cognito.ClientAttributes().with_standard_attributes(email=True, email_verified=True).with_custom_attributes("tenantId")
        write_attrs = cognito.ClientAttributes().with_standard_attributes(email=True)
        self.client = self.user_pool.add_client(
            "CliClient",
            user_pool_client_name=f"{cfg.prefix}-cli",
            generate_secret=False,
            # USER_PASSWORD_AUTH keeps the sample scripts dependency-free.
            # A browser app would use SRP instead.
            auth_flows=cognito.AuthFlow(user_password=True, user_srp=True),
            prevent_user_existence_errors=True,
            read_attributes=read_attrs,
            write_attributes=write_attrs,
            access_token_validity=Duration.minutes(60),
            id_token_validity=Duration.minutes(60),
            refresh_token_validity=Duration.days(1),
            enable_token_revocation=True,
        )

        self.issuer = f"https://cognito-idp.{self.region}.amazonaws.com/{self.user_pool.user_pool_id}"
        CfnOutput(self, "UserPoolId", value=self.user_pool.user_pool_id)
        CfnOutput(self, "UserPoolClientId", value=self.client.user_pool_client_id)
        CfnOutput(self, "Issuer", value=self.issuer)
