"""Dashboard and alarms for the control plane and tenant runtimes."""

from aws_cdk import Duration, Stack
from aws_cdk import aws_cloudwatch as cw
from aws_cdk import aws_cloudwatch_actions as cw_actions
from aws_cdk import aws_sns as sns
from aws_cdk import aws_sns_subscriptions as subs
from constructs import Construct

from infra.config import AppConfig
from infra.stacks.control_plane_stack import ControlPlaneStack
from infra.stacks.foundation_stack import FoundationStack

NS = "SaaSMicroVM"
RUNTIME_NS = "SaaSMicroVM/Runtime"


class ObservabilityStack(Stack):
    def __init__(self, scope: Construct, cid: str, *, cfg: AppConfig, control_plane: ControlPlaneStack, foundation: FoundationStack, **kwargs) -> None:
        super().__init__(scope, cid, **kwargs)
        topic = sns.Topic(self, "Alarms", display_name=f"{cfg.prefix} alarms", master_key=foundation.key, enforce_ssl=True)
        if cfg.alarm_email:
            topic.add_subscription(subs.EmailSubscription(cfg.alarm_email))
        action = cw_actions.SnsAction(topic)

        def metric(name: str, stat: str = "Sum", dims: dict | None = None, ns: str = NS) -> cw.Metric:
            return cw.Metric(namespace=ns, metric_name=name, statistic=stat, period=Duration.minutes(5), dimensions_map=dims)

        def alarm(cid_: str, m: cw.IMetric, threshold: float, description: str) -> cw.Alarm:
            a = cw.Alarm(
                self,
                cid_,
                metric=m,
                threshold=threshold,
                evaluation_periods=1,
                comparison_operator=cw.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
                treat_missing_data=cw.TreatMissingData.NOT_BREACHING,
                alarm_description=description,
            )
            a.add_alarm_action(action)
            return a

        fns = control_plane.functions
        alarm("RouterErrors", fns["Router"].metric_errors(period=Duration.minutes(5)), 5, "Router Lambda errors")
        alarm("ProvisionerErrors", fns["Provisioner"].metric_errors(period=Duration.minutes(5)), 1, "Provisioner Lambda errors")
        alarm("ReconcilerErrors", fns["Reconciler"].metric_errors(period=Duration.minutes(15)), 1, "Reconciler Lambda errors")
        alarm("ProvisionFailed", metric("ProvisionFailed", dims={"Tier": "premium"}), 1, "A premium tenant failed to provision")

        # Metric alarms can't use SEARCH(). A Metrics Insights query aggregates
        # across every value of a dimension (all tiers, all tenants) and is
        # supported in alarms.
        def insights(query: str, label: str) -> cw.MathExpression:
            return cw.MathExpression(expression=query, label=label, period=Duration.minutes(5))

        alarm(
            "QuotaExceeded",
            insights('SELECT SUM(QuotaExceeded) FROM SCHEMA("SaaSMicroVM", Tier)', "QuotaExceeded"),
            1,
            "MicroVM quota or capacity reached",
        )
        alarm(
            "PremiumCold",
            insights('SELECT SUM(PremiumColdRequest) FROM SCHEMA("SaaSMicroVM", Tier)', "PremiumCold"),
            1,
            "A premium tenant had no running MicroVM",
        )
        alarm(
            "EnvelopeMismatch",
            insights('SELECT SUM(EnvelopeTenantMismatch) FROM SCHEMA("SaaSMicroVM/Runtime", TenantId)', "EnvelopeMismatch"),
            1,
            "A MicroVM received a request for another tenant (routing bug)",
        )
        alarm(
            "ApiServerErrors",
            cw.Metric(
                namespace="AWS/ApiGateway", metric_name="5xx", statistic="Sum", period=Duration.minutes(5), dimensions_map={"ApiId": control_plane.api.api_id}
            ),
            10,
            "HTTP API 5xx responses",
        )
        for i, dlq in enumerate(control_plane.dlqs):
            alarm(
                f"Dlq{i}", dlq.metric_approximate_number_of_messages_visible(period=Duration.minutes(5), statistic="Maximum"), 1, f"Messages in {dlq.node.path}"
            )

        dash = cw.Dashboard(self, "Dashboard", dashboard_name=f"{cfg.prefix}-overview")
        search = lambda expr, label: cw.MathExpression(expression=expr, label=label, period=Duration.minutes(5))  # noqa: E731
        dash.add_widgets(
            cw.GraphWidget(
                title="Router requests by tenant",
                left=[search("SEARCH('{SaaSMicroVM,TenantId,Tier} MetricName=\"RouterRequests\"', 'Sum', 300)", "requests")],
                width=12,
            ),
            cw.GraphWidget(
                title="Router latency p90 by tenant (ms)",
                left=[search("SEARCH('{SaaSMicroVM,TenantId,Tier} MetricName=\"RouterLatencyMs\"', 'p90', 300)", "p90")],
                width=12,
            ),
        )
        dash.add_widgets(
            cw.GraphWidget(
                title="Upstream errors by tenant",
                left=[search("SEARCH('{SaaSMicroVM,TenantId,Tier} MetricName=\"RouterUpstreamError\"', 'Sum', 300)", "errors")],
                width=8,
            ),
            cw.GraphWidget(title="MicroVMs by state", left=[search("SEARCH('{SaaSMicroVM,State} MetricName=\"MicroVMs\"', 'Maximum', 300)", "vms")], width=8),
            cw.GraphWidget(
                title="Provisioning time (ms)", left=[search("SEARCH('{SaaSMicroVM,Tier} MetricName=\"ProvisionMs\"', 'p90', 300)", "p90")], width=8
            ),
        )
        dash.add_widgets(
            cw.GraphWidget(
                title="Running baseline GB-seconds by tenant (showback)",
                left=[search("SEARCH('{SaaSMicroVM,TenantId,Tier} MetricName=\"RunningBaselineGbSeconds\"', 'Sum', 3600)", "gbs")],
                width=12,
            ),
            cw.GraphWidget(
                title="Handler time in MicroVM (ms)",
                left=[search("SEARCH('{SaaSMicroVM/Runtime,TenantId} MetricName=\"InvokeMs\"', 'p90', 300)", "p90")],
                width=12,
            ),
        )
        _ = RUNTIME_NS
