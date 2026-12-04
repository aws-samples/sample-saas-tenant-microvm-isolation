"""CDK assertions for the security properties the isolation model depends on."""

import json
import re
from pathlib import Path

import aws_cdk as cdk
import pytest
from aws_cdk.assertions import Match, Template

ROOT = Path(__file__).resolve().parents[2]


def _synth(extra: dict | None = None) -> dict[str, Template]:
    import app as app_module

    ctx = json.loads((ROOT / "cdk.json").read_text())["context"]
    ctx.update(extra or {})
    ctx["nag"] = "false"  # cdk-nag runs in `cdk synth`; these tests check specific properties
    application = cdk.App(context=ctx, outdir=str(ROOT / "cdk.out.test"))
    stacks = app_module.build(application)
    return {name: Template.from_stack(stack) for name, stack in stacks.items()}


@pytest.fixture(scope="module")
def templates() -> dict[str, Template]:
    return _synth()


def _statements(template: Template, logical_prefix: str) -> list[dict]:
    out = []
    for lid, res in template.find_resources("AWS::IAM::Policy").items():
        if lid.startswith(logical_prefix):
            out += res["Properties"]["PolicyDocument"]["Statement"]
    return out


def _actions(stmt: dict) -> list[str]:
    a = stmt["Action"]
    return a if isinstance(a, list) else [a]


def test_two_tier_images(templates):
    images = templates["runtime"].find_resources("AWS::Lambda::MicrovmImage")
    sizes = sorted(r["Properties"]["Resources"][0]["MinimumMemoryInMiB"] for r in images.values())
    assert sizes == [1024, 4096]
    for r in images.values():
        hooks = r["Properties"]["Hooks"]
        assert hooks["Port"] == 9000
        assert hooks["MicrovmHooks"]["Run"] == "ENABLED"
        assert r["Properties"]["AdditionalOsCapabilities"] == []


def test_execution_role_is_logs_only(templates):
    stmts = _statements(templates["runtime"], "ExecutionRole")
    actions = {a for s in stmts for a in _actions(s)}
    assert actions and all(a.startswith("logs:") for a in actions), actions


def test_tenant_access_role_is_abac_scoped(templates):
    tpl = templates["control_plane"]
    stmts = _statements(tpl, "TenantAccessRole")
    assert stmts
    for s in stmts:
        resources = json.dumps(s["Resource"])
        assert resources != '"*"'
        if any(a.startswith(("s3:", "secretsmanager:")) for a in _actions(s)):
            text = resources + json.dumps(s.get("Condition", {}))
            assert "${aws:PrincipalTag/tenantId}" in text, s
    roles = tpl.find_resources("AWS::IAM::Role")
    trust = next(r for lid, r in roles.items() if lid.startswith("TenantAccessRole"))["Properties"]["AssumeRolePolicyDocument"]["Statement"]
    assert len(trust) == 1
    assert set(trust[0]["Action"]) == {"sts:AssumeRole", "sts:TagSession"}
    assert trust[0]["Condition"]["ForAllValues:StringEquals"]["aws:TagKeys"] == ["tenantId"]
    assert "RouterFn" in json.dumps(trust[0]["Principal"])


def test_only_provisioner_runs_microvms_and_passes_role(templates):
    tpl = templates["control_plane"]
    for lid, res in tpl.find_resources("AWS::IAM::Policy").items():
        actions = {a for s in res["Properties"]["PolicyDocument"]["Statement"] for a in _actions(s)}
        if "lambda:RunMicrovm" in actions or "iam:PassRole" in actions:
            assert lid.startswith("ProvisionerFn"), lid


def test_only_router_assumes_tenant_role(templates):
    tpl = templates["control_plane"]
    for lid, res in tpl.find_resources("AWS::IAM::Policy").items():
        actions = {a for s in res["Properties"]["PolicyDocument"]["Statement"] for a in _actions(s)}
        if "sts:AssumeRole" in actions:
            assert lid.startswith("RouterFn"), lid


def test_router_cannot_terminate_or_run(templates):
    stmts = _statements(templates["control_plane"], "RouterFn")
    actions = {a for s in stmts for a in _actions(s)}
    assert "lambda:CreateMicrovmAuthToken" in actions
    assert not actions & {"lambda:RunMicrovm", "lambda:TerminateMicrovm", "lambda:CreateMicrovmShellAuthToken", "iam:PassRole"}


def test_no_shell_access_anywhere():
    for base in ("control_plane", "infra", "runtime"):
        for path in (ROOT / base).rglob("*.py"):
            text = path.read_text()
            assert "SHELL_INGRESS" not in text, path
            assert "create_microvm_shell_auth_token" not in text, path


def test_microvm_security_group_isolated(templates):
    tpl = templates["network"]
    groups = tpl.find_resources("AWS::EC2::SecurityGroup")
    sg_id, sg = next((k, v) for k, v in groups.items() if k.startswith("MicroVmEgressSg"))
    inline = sg["Properties"].get("SecurityGroupEgress", [])
    standalone = [r["Properties"] for r in tpl.find_resources("AWS::EC2::SecurityGroupEgress").values() if json.dumps(r["Properties"]["GroupId"]).count(sg_id)]
    rules = inline + standalone
    assert rules
    for rule in rules:
        assert rule.get("IpProtocol") == "tcp" and rule.get("FromPort") == 443 and rule.get("ToPort") == 443, rule
        assert rule.get("CidrIp") != "0.0.0.0/0", "isolated mode must not allow internet egress"
    assert not tpl.find_resources("AWS::EC2::NatGateway")
    assert not tpl.find_resources("AWS::EC2::InternetGateway")


def test_endpoint_policies_restrict_to_account(templates):
    endpoints = templates["network"].find_resources("AWS::EC2::VPCEndpoint")
    assert len(endpoints) == 2
    for ep in endpoints.values():
        doc = json.dumps(ep["Properties"]["PolicyDocument"])
        assert "aws:ResourceAccount" in doc


def test_endpoint_policies_have_no_action_wildcards(templates):
    for lid, ep in templates["network"].find_resources("AWS::EC2::VPCEndpoint").items():
        for stmt in ep["Properties"]["PolicyDocument"]["Statement"]:
            assert not [a for a in _actions(stmt) if a.endswith("*")], lid


def test_connector_is_microvm_vpc_egress(templates):
    templates["network"].has_resource_properties(
        "AWS::Lambda::NetworkConnector",
        {"Configuration": {"VpcEgressConfiguration": Match.object_like({"AssociatedComputeResourceTypes": ["MicroVm"], "NetworkProtocol": "IPv4"})}},
    )


def test_buckets_encrypted_and_tls_only(templates):
    tpl = templates["foundation"]
    for lid, b in tpl.find_resources("AWS::S3::Bucket").items():
        props = b["Properties"]
        assert props["PublicAccessBlockConfiguration"]["BlockPublicAcls"] is True
        assert props["BucketEncryption"]["ServerSideEncryptionConfiguration"]
    policies = json.dumps(tpl.find_resources("AWS::S3::BucketPolicy"))
    assert policies.count('"aws:SecureTransport": "false"') >= 3


def test_all_api_routes_use_jwt(templates):
    routes = templates["control_plane"].find_resources("AWS::ApiGatewayV2::Route")
    assert len(routes) == 7
    for r in routes.values():
        assert r["Properties"]["AuthorizationType"] == "JWT"


def test_user_pool_tenant_attribute_immutable(templates):
    tpl = templates["identity"]
    pool = next(iter(tpl.find_resources("AWS::Cognito::UserPool").values()))["Properties"]
    attr = next(a for a in pool["Schema"] if a["Name"] == "tenantId")
    assert attr["Mutable"] is False
    assert pool["AdminCreateUserConfig"]["AllowAdminCreateUserOnly"] is True
    client = next(iter(tpl.find_resources("AWS::Cognito::UserPoolClient").values()))["Properties"]
    assert "custom:tenantId" not in client["WriteAttributes"]
    assert "custom:tenantId" in client["ReadAttributes"]


def test_functions_are_python_314_arm(templates):
    for name in ("control_plane", "supply_chain", "identity"):
        for lid, fn in templates[name].find_resources("AWS::Lambda::Function").items():
            props = fn["Properties"]
            if props.get("Handler") == "handler.handler":
                assert props["Runtime"] == "python3.14", lid
                assert props["Architectures"] == ["arm64"], lid


def test_allowlist_mode_adds_firewall():
    tpls = _synth({"egressMode": "allowlist", "egressAllowedDomains": ["api.example.com"]})
    net = tpls["network"]
    net.resource_count_is("AWS::NetworkFirewall::Firewall", 1)
    net.has_resource_properties(
        "AWS::NetworkFirewall::RuleGroup",
        {
            "RuleGroup": Match.object_like(
                {
                    "RulesSource": {
                        "RulesSourceList": {"GeneratedRulesType": "ALLOWLIST", "TargetTypes": ["TLS_SNI", "HTTP_HOST"], "Targets": ["api.example.com"]}
                    }
                }
            )
        },
    )


def test_allowlist_rejects_microvm_domains():
    with pytest.raises(ValueError):
        _synth({"egressMode": "allowlist", "egressAllowedDomains": [".lambda-microvm.us-east-1.on.aws"]})


def _import_values(node) -> list[str]:
    if isinstance(node, dict):
        found = [json.dumps(node["Fn::ImportValue"])] if "Fn::ImportValue" in node else []
        return found + [v for child in node.values() for v in _import_values(child)]
    if isinstance(node, list):
        return [v for child in node for v in _import_values(child)]
    return []


def test_layers_are_per_stack_not_imported(templates):
    # A layer ARN imported from another stack becomes a CloudFormation export.
    # An export in use can't change, so any saas_shared edit would block deploys.
    for name, template in templates.items():
        body = template.to_json()
        assert not [v for v in _import_values(body) if "Layer" in v], name
        functions = template.find_resources("AWS::Lambda::Function")
        if any(f["Properties"].get("Layers") for f in functions.values()):
            assert len(template.find_resources("AWS::Lambda::LayerVersion")) == 2, name


def test_alarms_do_not_use_search(templates):
    # CloudWatch rejects SEARCH() in metric alarms; dashboards may use it.
    for name, template in templates.items():
        for lid, alarm in template.find_resources("AWS::CloudWatch::Alarm").items():
            for m in alarm["Properties"].get("Metrics", []):
                assert "SEARCH(" not in m.get("Expression", ""), f"{name}/{lid}"


def test_router_can_use_registry_key(templates):
    stmts = _statements(templates["control_plane"], "RouterFnServiceRoleDefaultPolicy")
    kms = {a for s in stmts for a in _actions(s) if a.startswith("kms:")}
    assert {"kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"} <= kms


def test_image_pipeline_stack_synthesizes():
    templates = _synth({"enableImagePipeline": True})
    stmts = _statements(templates["image_pipeline"], "BaseImageWatcherFnServiceRoleDefaultPolicy")
    assert any("codebuild:StartBuild" in _actions(s) for s in stmts)


def test_sbomgen_is_pinned_and_verified():
    spec = (ROOT / "control_plane" / "scan" / "codebuild" / "buildspec.yml").read_text()
    assert "latest" not in spec
    assert re.search(r'SBOMGEN_VERSION: "\d+\.\d+\.\d+"', spec)
    assert re.search(r'SBOMGEN_SHA256: "[0-9a-f]{64}"', spec)
    download = spec.index("/linux/arm64/inspector-sbomgen.zip")
    verify = spec.index("sha256sum -c -")
    unzip = spec.index("unzip -q /tmp/sbomgen.zip")
    assert download < verify < unzip, "checksum must be verified before the zip is extracted"
