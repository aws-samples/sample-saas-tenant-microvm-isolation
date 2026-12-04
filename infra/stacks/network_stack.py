"""VPC egress for tenant MicroVMs.

``isolated`` mode (default)
    Isolated subnets with no route to the internet. The MicroVM security group
    allows TCP 443 only to the Secrets Manager interface endpoint and the S3
    gateway endpoint (prefix list). Endpoint policies allow only resources in
    this account, which blocks exfiltration to an attacker's bucket.

``allowlist`` mode
    Adds AWS Network Firewall with a domain allow list (TLS SNI and HTTP Host)
    and a NAT gateway. Everything not on the list is dropped, including other
    tenants' ``*.lambda-microvm.<region>.on.aws`` endpoints. To keep the sample
    cheap this uses one firewall endpoint and one NAT gateway; production
    deployments should use one of each per Availability Zone.
"""

from aws_cdk import CfnOutput, Fn, Stack
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_iam as iam
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_networkfirewall as nfw
from aws_cdk import custom_resources as cr
from constructs import Construct

from infra.config import AppConfig

EGRESS_SUBNETS = "microvm-egress"
ENDPOINT_SUBNETS = "endpoints"
FIREWALL_SUBNETS = "firewall"


class NetworkStack(Stack):
    def __init__(self, scope: Construct, cid: str, *, cfg: AppConfig, **kwargs) -> None:
        super().__init__(scope, cid, **kwargs)
        allowlist = cfg.egress_mode == "allowlist"
        for domain in cfg.egress_allowed_domains:
            if "lambda-microvm" in domain or domain in ("*", "."):
                raise ValueError(f"egressAllowedDomains may not include {domain!r}")

        subnets = [
            ec2.SubnetConfiguration(name=EGRESS_SUBNETS, subnet_type=ec2.SubnetType.PRIVATE_ISOLATED, cidr_mask=22),
            ec2.SubnetConfiguration(name=ENDPOINT_SUBNETS, subnet_type=ec2.SubnetType.PRIVATE_ISOLATED, cidr_mask=27),
        ]
        if allowlist:
            subnets += [
                ec2.SubnetConfiguration(name="public", subnet_type=ec2.SubnetType.PUBLIC, cidr_mask=27),
                ec2.SubnetConfiguration(name=FIREWALL_SUBNETS, subnet_type=ec2.SubnetType.PRIVATE_ISOLATED, cidr_mask=28),
            ]
        self.vpc = ec2.Vpc(
            self,
            "Vpc",
            ip_addresses=ec2.IpAddresses.cidr("10.40.0.0/16"),
            max_azs=cfg.max_azs,
            nat_gateways=0,
            subnet_configuration=subnets,
            enable_dns_hostnames=True,
            enable_dns_support=True,
        )
        flow_logs = logs.LogGroup(self, "FlowLogs", retention=logs.RetentionDays.ONE_MONTH)
        self.vpc.add_flow_log("FlowLog", destination=ec2.FlowLogDestination.to_cloud_watch_logs(flow_logs), traffic_type=ec2.FlowLogTrafficType.REJECT)

        egress_subnets = self.vpc.select_subnets(subnet_group_name=EGRESS_SUBNETS)

        # --- Security groups -------------------------------------------------
        self.microvm_sg = ec2.SecurityGroup(
            self,
            "MicroVmEgressSg",
            vpc=self.vpc,
            description="Tenant MicroVM ENIs: HTTPS to VPC endpoints only (isolated) or via firewall (allowlist)",
            allow_all_outbound=False,
        )
        endpoint_sg = ec2.SecurityGroup(self, "EndpointSg", vpc=self.vpc, description="Interface endpoints for tenant MicroVMs", allow_all_outbound=False)
        endpoint_sg.add_ingress_rule(self.microvm_sg, ec2.Port.tcp(443), "HTTPS from tenant MicroVMs")
        self.microvm_sg.add_egress_rule(endpoint_sg, ec2.Port.tcp(443), "HTTPS to interface endpoints")

        # --- VPC endpoints (account-scoped policies) -------------------------
        same_account = {"StringEquals": {"aws:ResourceAccount": self.account}}
        s3_endpoint = self.vpc.add_gateway_endpoint(
            "S3",
            service=ec2.GatewayVpcEndpointAwsService.S3,
            subnets=[ec2.SubnetSelection(subnet_group_name=EGRESS_SUBNETS)],
        )
        # Only the object actions tenant MicroVMs use: the presigned code
        # download (GetObject) and the TenantAccessRole data actions. A later
        # IAM mistake that grants bucket-level actions is still stopped here.
        s3_endpoint.add_to_policy(
            iam.PolicyStatement(
                principals=[iam.AnyPrincipal()],
                actions=["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"],
                resources=["*"],
                conditions=same_account,
            )
        )
        sm_endpoint = self.vpc.add_interface_endpoint(
            "SecretsManager",
            service=ec2.InterfaceVpcEndpointAwsService.SECRETS_MANAGER,
            subnets=ec2.SubnetSelection(subnet_group_name=ENDPOINT_SUBNETS),
            security_groups=[endpoint_sg],
            private_dns_enabled=True,
        )
        sm_endpoint.add_to_policy(
            iam.PolicyStatement(
                principals=[iam.AnyPrincipal()],
                actions=["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"],
                resources=["*"],
                conditions=same_account,
            )
        )

        # S3 gateway endpoint traffic is matched by the AWS-managed prefix list.
        prefix_list = cr.AwsCustomResource(
            self,
            "S3PrefixList",
            on_update=cr.AwsSdkCall(
                service="EC2",
                action="describeManagedPrefixLists",
                parameters={"Filters": [{"Name": "prefix-list-name", "Values": [f"com.amazonaws.{self.region}.s3"]}]},
                physical_resource_id=cr.PhysicalResourceId.of(f"s3-prefix-list-{self.region}"),
                output_paths=["PrefixLists.0.PrefixListId"],
            ),
            policy=cr.AwsCustomResourcePolicy.from_sdk_calls(resources=cr.AwsCustomResourcePolicy.ANY_RESOURCE),
            install_latest_aws_sdk=False,
        )
        self.microvm_sg.add_egress_rule(
            ec2.Peer.prefix_list(prefix_list.get_response_field("PrefixLists.0.PrefixListId")),
            ec2.Port.tcp(443),
            "HTTPS to S3 through the gateway endpoint",
        )

        if allowlist:
            self._add_firewall(cfg, egress_subnets)
            self.microvm_sg.add_egress_rule(ec2.Peer.any_ipv4(), ec2.Port.tcp(443), "HTTPS, filtered by Network Firewall domain allow list")

        # --- Lambda network connector ----------------------------------------
        operator_role = iam.Role(
            self,
            "ConnectorOperatorRole",
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
            description="Lets Lambda manage MicroVM egress ENIs in this VPC",
        )
        subnet_arns = [f"arn:aws:ec2:{self.region}:{self.account}:subnet/{s.subnet_id}" for s in egress_subnets.subnets]
        operator_role.add_to_policy(
            iam.PolicyStatement(
                sid="CreateENI",
                actions=["ec2:CreateNetworkInterface"],
                resources=[
                    f"arn:aws:ec2:{self.region}:{self.account}:network-interface/*",
                    *subnet_arns,
                    f"arn:aws:ec2:{self.region}:{self.account}:security-group/{self.microvm_sg.security_group_id}",
                ],
            )
        )
        operator_role.add_to_policy(
            iam.PolicyStatement(
                sid="ManageConnectorENI",
                actions=["ec2:CreateTags", "ec2:DeleteNetworkInterface", "ec2:ModifyNetworkInterfaceAttribute"],
                resources=[f"arn:aws:ec2:{self.region}:{self.account}:network-interface/*"],
                conditions={"StringEquals": {"ec2:ManagedResourceOperator": "network-connectors.lambda.amazonaws.com"}},
            )
        )
        operator_role.add_to_policy(
            iam.PolicyStatement(
                sid="Describe",
                actions=["ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets", "ec2:DescribeSecurityGroups", "ec2:DescribeVpcs"],
                resources=["*"],
            )
        )
        self.connector = lambda_.CfnNetworkConnector(
            self,
            "TenantEgressConnector",
            name=f"{cfg.prefix}-tenant-egress",
            operator_role=operator_role.role_arn,
            configuration=lambda_.CfnNetworkConnector.ConfigProperty(
                vpc_egress_configuration=lambda_.CfnNetworkConnector.VpcEgressConfigurationProperty(
                    subnet_ids=egress_subnets.subnet_ids,
                    security_group_ids=[self.microvm_sg.security_group_id],
                    network_protocol="IPv4",
                    associated_compute_resource_types=["MicroVm"],
                )
            ),
        )
        self.connector.node.add_dependency(operator_role)
        self.connector_arn = self.connector.attr_arn

        CfnOutput(self, "EgressConnectorArn", value=self.connector_arn)
        CfnOutput(self, "EgressMode", value=cfg.egress_mode)

    def _add_firewall(self, cfg: AppConfig, egress_subnets: ec2.SelectedSubnets) -> None:
        public = self.vpc.select_subnets(subnet_group_name="public").subnets[0]
        fw_subnet = self.vpc.select_subnets(subnet_group_name=FIREWALL_SUBNETS).subnets[0]

        eip = ec2.CfnEIP(self, "NatEip", domain="vpc")
        nat = ec2.CfnNatGateway(self, "Nat", subnet_id=public.subnet_id, allocation_id=eip.attr_allocation_id)

        rule_group = nfw.CfnRuleGroup(
            self,
            "DomainAllowList",
            capacity=100,
            rule_group_name=f"{cfg.prefix}-tenant-egress-allowlist",
            type="STATEFUL",
            rule_group=nfw.CfnRuleGroup.RuleGroupProperty(
                stateful_rule_options=nfw.CfnRuleGroup.StatefulRuleOptionsProperty(rule_order="STRICT_ORDER"),
                rules_source=nfw.CfnRuleGroup.RulesSourceProperty(
                    rules_source_list=nfw.CfnRuleGroup.RulesSourceListProperty(
                        generated_rules_type="ALLOWLIST",
                        target_types=["TLS_SNI", "HTTP_HOST"],
                        targets=list(cfg.egress_allowed_domains),
                    )
                ),
            ),
        )
        policy = nfw.CfnFirewallPolicy(
            self,
            "Policy",
            firewall_policy_name=f"{cfg.prefix}-tenant-egress",
            firewall_policy=nfw.CfnFirewallPolicy.FirewallPolicyProperty(
                stateless_default_actions=["aws:forward_to_sfe"],
                stateless_fragment_default_actions=["aws:forward_to_sfe"],
                stateful_engine_options=nfw.CfnFirewallPolicy.StatefulEngineOptionsProperty(rule_order="STRICT_ORDER"),
                stateful_default_actions=["aws:drop_established", "aws:alert_established"],
                stateful_rule_group_references=[
                    nfw.CfnFirewallPolicy.StatefulRuleGroupReferenceProperty(resource_arn=rule_group.attr_rule_group_arn, priority=100)
                ],
            ),
        )
        firewall = nfw.CfnFirewall(
            self,
            "Firewall",
            firewall_name=f"{cfg.prefix}-tenant-egress",
            firewall_policy_arn=policy.attr_firewall_policy_arn,
            vpc_id=self.vpc.vpc_id,
            subnet_mappings=[nfw.CfnFirewall.SubnetMappingProperty(subnet_id=fw_subnet.subnet_id)],
            delete_protection=False,
        )
        alert_logs = logs.LogGroup(self, "FirewallAlerts", retention=logs.RetentionDays.ONE_MONTH)
        nfw.CfnLoggingConfiguration(
            self,
            "FirewallLogging",
            firewall_arn=firewall.attr_firewall_arn,
            logging_configuration=nfw.CfnLoggingConfiguration.LoggingConfigurationProperty(
                log_destination_configs=[
                    nfw.CfnLoggingConfiguration.LogDestinationConfigProperty(
                        log_destination={"logGroup": alert_logs.log_group_name}, log_destination_type="CloudWatchLogs", log_type="ALERT"
                    )
                ]
            ),
        )
        # One firewall subnet, so EndpointIds has exactly one "az:vpce-id" entry.
        fw_endpoint = Fn.select(1, Fn.split(":", Fn.select(0, firewall.attr_endpoint_ids)))

        for i, subnet in enumerate(egress_subnets.subnets):
            ec2.CfnRoute(
                self, f"EgressToFirewall{i}", route_table_id=subnet.route_table.route_table_id, destination_cidr_block="0.0.0.0/0", vpc_endpoint_id=fw_endpoint
            )
            # Return path from the internet side goes back through the firewall.
            for j, pub in enumerate(self.vpc.select_subnets(subnet_group_name="public").subnets):
                ec2.CfnRoute(
                    self,
                    f"ReturnViaFirewall{i}x{j}",
                    route_table_id=pub.route_table.route_table_id,
                    destination_cidr_block=subnet.ipv4_cidr_block,
                    vpc_endpoint_id=fw_endpoint,
                )
        ec2.CfnRoute(
            self,
            "FirewallToNat",
            route_table_id=fw_subnet.route_table.route_table_id,
            destination_cidr_block="0.0.0.0/0",
            nat_gateway_id=nat.attr_nat_gateway_id,
        )
