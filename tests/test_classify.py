import pytest

from helpers import BOTO3_UA, CLI_UA, CONSOLE_UA, IAM_USER_BOB, ROLE_CI, SSO_ALICE, TERRAFORM_UA
from whodid.providers.aws_classify import classify_caller, describe_identity

SERVICE_IDENTITY = {"type": "AWSService", "invokedBy": "autoscaling.amazonaws.com"}


@pytest.mark.parametrize(
    "identity, user_agent, from_console, kind, label",
    [
        (IAM_USER_BOB, TERRAFORM_UA, None, "terraform", "Terraform 1.5.7"),
        (IAM_USER_BOB, "OpenTofu/1.6.0 terraform-provider-aws/5.31.0 aws-sdk-go-v2/1.24.0", None, "opentofu", "OpenTofu 1.6.0"),
        (IAM_USER_BOB, "terraform-provider-aws/dev aws-sdk-go/1.44.0", None, "terraform", "Terraform"),
        (IAM_USER_BOB, "pulumi-aws/6.0.0 aws-sdk-go-v2/1.24.0", None, "pulumi", "Pulumi"),
        (IAM_USER_BOB, CLI_UA, None, "cli", "AWS CLI 2.15.0"),
        (IAM_USER_BOB, "aws-cli/2.15.0 Python/3.11.6 Linux/5.10 exec-env/CloudShell exe/x86_64", "true", "cli", "AWS CLI 2.15.0 (CloudShell)"),
        (IAM_USER_BOB, BOTO3_UA, None, "sdk", "SDK (boto3 1.34.0)"),
        (IAM_USER_BOB, "aws-sdk-go-v2/1.24.0 os/linux lang/go#1.21.5", None, "sdk", "SDK (Go 1.24.0)"),
        (IAM_USER_BOB, "aws-sdk-js/3.500.0 ua/2.1 os/linux lang/js md/nodejs#20.11.0", None, "sdk", "SDK (JavaScript 3.500.0)"),
        (IAM_USER_BOB, "aws-sdk-java/2.21.0 Linux/5.10 OpenJDK_64-Bit_Server_VM/17", None, "sdk", "SDK (Java 2.21.0)"),
        (IAM_USER_BOB, "AWSPowerShell/4.1.500 .NET_Core/8.0", None, "powershell", "AWS Tools for PowerShell"),
        (IAM_USER_BOB, CONSOLE_UA, None, "console", "Console"),
        (IAM_USER_BOB, "[S3Console/0.4, aws-internal/3 aws-sdk-java/1.12.488]", None, "console", "Console"),
        (IAM_USER_BOB, "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36", None, "console", "Console"),
        (IAM_USER_BOB, "AWS Internal", "true", "console", "Console"),
        (IAM_USER_BOB, "AWS Internal", True, "console", "Console"),
        (IAM_USER_BOB, "AWS Internal", None, "aws-service", "AWS internal"),
        (dict(IAM_USER_BOB, invokedBy="cloudformation.amazonaws.com"), "cloudformation.amazonaws.com", "true", "cloudformation", "CloudFormation"),
        (SERVICE_IDENTITY, "autoscaling.amazonaws.com", None, "aws-service", "AWS service (Auto Scaling)"),
        (IAM_USER_BOB, "guardduty.amazonaws.com", None, "aws-service", "AWS service (guardduty.amazonaws.com)"),
        (IAM_USER_BOB, "my-custom-tool/1.0", None, "unknown", "Unknown (my-custom-tool/1.0)"),
        (IAM_USER_BOB, "", None, "unknown", "Unknown"),
        (None, None, None, "unknown", "Unknown"),
    ],
)
def test_classify_caller(identity, user_agent, from_console, kind, label):
    caller = classify_caller(identity, user_agent, from_console)
    assert (caller.kind, caller.label) == (kind, label)


def test_terraform_wins_over_the_go_sdk_it_is_built_on():
    assert "aws-sdk-go" in TERRAFORM_UA
    assert classify_caller(IAM_USER_BOB, TERRAFORM_UA).kind == "terraform"


def test_cli_wins_over_botocore():
    old_cli = "aws-cli/1.29.0 Python/3.9.6 Darwin/23.2.0 botocore/1.31.0"
    assert classify_caller(IAM_USER_BOB, old_cli).label == "AWS CLI 1.29.0"


def test_long_unknown_user_agent_is_clipped():
    caller = classify_caller(IAM_USER_BOB, "x" * 200)
    assert caller.kind == "unknown"
    assert len(caller.label) < 60


@pytest.mark.parametrize(
    "identity, expected",
    [
        ({"type": "Root", "arn": "arn:aws:iam::123456789012:root"}, "root"),
        (IAM_USER_BOB, "bob"),
        ({"type": "IAMUser", "arn": "arn:aws:iam::123456789012:user/team/carol"}, "carol"),
        (SSO_ALICE, "alice@example.com (SSO AdministratorAccess)"),
        (ROLE_CI, "ci-deploy/github-actions"),
        (
            {"type": "AssumedRole", "principalId": "AROAEXAMPLE:i-0123456789abcdef0", "sessionContext": {"sessionIssuer": {"userName": "web-instance-role"}}},
            "web-instance-role/i-0123456789abcdef0",
        ),
        ({"type": "FederatedUser", "arn": "arn:aws:sts::123456789012:federated-user/dave"}, "dave"),
        ({"type": "AWSService", "invokedBy": "autoscaling.amazonaws.com"}, "autoscaling.amazonaws.com"),
        ({"type": "AWSAccount", "accountId": "999999999999", "principalId": "AIDAOTHER"}, "account 999999999999"),
        ({"type": "SAMLUser", "userName": "erin@example.com", "principalId": "abc:erin"}, "erin@example.com"),
    ],
)
def test_describe_identity(identity, expected):
    assert describe_identity(identity) == expected


def test_describe_identity_falls_back_to_the_event_username():
    assert describe_identity({}, "frank") == "frank"
    assert describe_identity(None) == "unknown"


def test_pulumi_wins_over_the_terraform_provider_it_wraps():
    wrapped = "pulumi-aws/6.0.0 terraform-provider-aws/5.31.0 aws-sdk-go-v2/1.24.0"
    assert classify_caller(IAM_USER_BOB, wrapped).label == "Pulumi"


def test_aws_internal_with_a_version_suffix_is_recognised():
    # CloudTrail documents the value as "AWS Internal/#".
    assert classify_caller(IAM_USER_BOB, "AWS Internal/3").label == "AWS internal"
