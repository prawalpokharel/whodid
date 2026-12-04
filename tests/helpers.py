"""Hand-built audit-log fixtures, stubbed clients and fakes shared by the tests."""

import json
from datetime import datetime, timezone

import boto3
from botocore.stub import ANY, Stubber

TERRAFORM_UA = (
    "APN/1.0 HashiCorp/1.0 Terraform/1.5.7 (+https://www.terraform.io) "
    "terraform-provider-aws/5.31.0 (+https://registry.terraform.io/providers/hashicorp/aws) "
    "aws-sdk-go-v2/1.24.0 os/linux lang/go#1.21.5 md/GOOS#linux md/GOARCH#amd64 api/ec2#1.141.0"
)
CLI_UA = (
    "aws-cli/2.15.0 md/awscrt#0.19.19 ua/2.0 os/macos#23.2.0 md/arch#arm64 "
    "lang/python#3.11.6 md/pyimpl#CPython cfg/retry-mode#standard "
    "md/installer#exe md/prompt#off md/command#ec2.authorize-security-group-ingress"
)
BOTO3_UA = "Boto3/1.34.0 md/Botocore#1.34.0 ua/2.0 os/linux#5.10 md/arch#x86_64 lang/python#3.11.6"
CONSOLE_UA = "console.ec2.amazonaws.com"

IAM_USER_BOB = {
    "type": "IAMUser",
    "principalId": "AIDAEXAMPLEBOB",
    "arn": "arn:aws:iam::123456789012:user/bob",
    "accountId": "123456789012",
    "userName": "bob",
}
SSO_ALICE = {
    "type": "AssumedRole",
    "principalId": "AROAEXAMPLE:alice@example.com",
    "arn": (
        "arn:aws:sts::123456789012:assumed-role/"
        "AWSReservedSSO_AdministratorAccess_0123456789abcdef/alice@example.com"
    ),
    "accountId": "123456789012",
    "sessionContext": {
        "sessionIssuer": {
            "type": "Role",
            "arn": (
                "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/"
                "AWSReservedSSO_AdministratorAccess_0123456789abcdef"
            ),
            "userName": "AWSReservedSSO_AdministratorAccess_0123456789abcdef",
        }
    },
}
ROLE_CI = {
    "type": "AssumedRole",
    "principalId": "AROAEXAMPLECI:github-actions",
    "arn": "arn:aws:sts::123456789012:assumed-role/ci-deploy/github-actions",
    "accountId": "123456789012",
    "sessionContext": {
        "sessionIssuer": {
            "type": "Role",
            "arn": "arn:aws:iam::123456789012:role/ci-deploy",
            "userName": "ci-deploy",
        }
    },
}


def utc(year, month, day, hour=0, minute=0):
    return datetime(year, month, day, hour, minute, tzinfo=timezone.utc)


def make_event(
    event_id,
    name,
    when,
    identity=None,
    user_agent=CLI_UA,
    read_only=False,
    error_code=None,
    resource="sg-0abc1234def567890",
    resource_type="AWS::EC2::SecurityGroup",
    console=None,
    region="us-east-1",
    source="ec2.amazonaws.com",
):
    """Build one item shaped like a CloudTrail ``LookupEvents`` result."""
    identity = IAM_USER_BOB if identity is None else identity
    detail = {
        "eventVersion": "1.09",
        "userIdentity": identity,
        "eventTime": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": source,
        "eventName": name,
        "awsRegion": region,
        "sourceIPAddress": "203.0.113.10",
        "userAgent": user_agent,
        "readOnly": read_only,
        "eventID": event_id,
        "eventType": "AwsApiCall",
    }
    if error_code:
        detail["errorCode"] = error_code
        detail["errorMessage"] = "You are not authorized to perform this operation."
    if console is not None:
        detail["sessionCredentialFromConsole"] = console
    return {
        "EventId": event_id,
        "EventName": name,
        "ReadOnly": "true" if read_only else "false",
        "EventTime": when,
        "EventSource": source,
        "Username": identity.get("userName") or "someone",
        "Resources": [{"ResourceType": resource_type, "ResourceName": resource}],
        "CloudTrailEvent": json.dumps(detail),
    }


def stub_client(region="us-east-1"):
    """A real boto3 CloudTrail client with fake credentials and a Stubber on it."""
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name=region,
    )
    client = session.client("cloudtrail")
    stubber = Stubber(client)
    stubber.activate()
    return client, stubber


def expect_lookup(stubber, name, events, next_token=None, after_token=None):
    """Queue one ``lookup_events`` page for resource ``name``."""
    params = {
        "LookupAttributes": [{"AttributeKey": "ResourceName", "AttributeValue": name}],
        "StartTime": ANY,
        "EndTime": ANY,
        "MaxResults": 50,
    }
    if after_token:
        params["NextToken"] = after_token
    response = {"Events": events}
    if next_token:
        response["NextToken"] = next_token
    stubber.add_response("lookup_events", response, params)


class FakeContext:
    """Stands in for ``whodid.providers.aws.AwsContext`` and hands out stubbed clients."""

    def __init__(self, clients, default_region="us-east-1"):
        self.clients = clients
        self._default_region = default_region
        self.profile = None
        self.region_arg = None
        self.requested = []

    def __call__(self, profile=None, region=None):
        self.profile = profile
        self.region_arg = region
        return self

    @property
    def default_region(self):
        return self._default_region

    def all_regions(self):
        return list(self.clients)

    def client(self, region):
        self.requested.append(region)
        return self.clients[region]


def aws_factories(context):
    """Provider factories for ``main`` that build the AWS back end on a fake context."""
    from whodid.providers.aws import AwsProvider

    def build(args):
        return AwsProvider(
            region=args.region,
            profile=args.profile,
            all_regions=args.all_regions,
            context_factory=context,
        )

    return {"aws": build}


# --- shared by the Azure and Google Cloud tests -----------------------------

class FakeHttp:
    """Stands in for ``_http.request_json``: replays queued responses, records calls."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, method, url, token, body=None):
        self.calls.append({"method": method, "url": url, "token": token, "body": body})
        if not self.responses:
            raise AssertionError("unexpected extra HTTP request: " + url)
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


class FakeCli:
    """Stands in for ``_http.run_cli``: answers from a handler, records commands."""

    def __init__(self, handler):
        self.handler = handler
        self.commands = []

    def __call__(self, command, timeout=60):
        self.commands.append(list(command))
        result = self.handler(list(command))
        if isinstance(result, Exception):
            raise result
        return result


def make_query(resource, days=90, end=None, **options):
    from datetime import timedelta

    from whodid.providers.base import Query

    end = end or utc(2026, 12, 1)
    return Query(resource=resource, start=end - timedelta(days=days), end=end, **options)
