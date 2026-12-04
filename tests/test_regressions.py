"""Bugs found in review, each pinned by a test so it cannot come back."""

import json

import pytest

from helpers import (
    BOTO3_UA,
    CLI_UA,
    IAM_USER_BOB,
    SSO_ALICE,
    FakeCli,
    FakeContext,
    FakeHttp,
    aws_factories,
    expect_lookup,
    make_event,
    make_query,
    stub_client,
    utc,
)
from whodid.cli import EXIT_ERROR, EXIT_FOUND, EXIT_NOTHING, main
from whodid.model import EPOCH, parse_timestamp
from whodid.providers import _http
from whodid.providers import azure as azure_backend
from whodid.providers import gcp as gcp_backend
from whodid.providers.aws import lookup_resource
from whodid.providers.aws_classify import classify_caller, describe_identity
from whodid.providers.base import WhodidError
from whodid.render import render_table

NOW = utc(2026, 12, 1)
SECRET = "ya29.SECRET-VALUE"
SUB = "11111111-2222-3333-4444-555555555555"
ROLE_ARN = "arn:aws:iam::123456789012:role/deploy"
PORTAL = "c44b4083-3bb0-49c1-b47d-974e53cbdf3c"
VM = "projects/my-project/zones/us-central1-a/instances/my-vm"


def refuse_cli(command):
    raise AssertionError("no CLI call expected: " + " ".join(command))


def gcp_entry(insert_id, method, when, resource_name=VM, log="activity", **extra):
    payload = {
        "serviceName": "compute.googleapis.com",
        "methodName": method,
        "resourceName": resource_name,
        "authenticationInfo": {"principalEmail": "alice@example.com"},
        "requestMetadata": {"callerSuppliedUserAgent": "gcloud/460.0.0"},
    }
    payload.update(extra.pop("payload", {}))
    entry = {
        "insertId": insert_id,
        "timestamp": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "logName": "projects/my-project/logs/cloudaudit.googleapis.com%2F" + log,
        "protoPayload": payload,
    }
    entry.update(extra)
    return entry


def azure_record(event_id, when, resource_id, caller="alice@example.com", claims=None):
    return {
        "eventDataId": event_id,
        "operationId": event_id,
        "eventTimestamp": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "operationName": {"value": "Microsoft.Web/sites/write"},
        "status": {"value": "Succeeded"},
        "category": {"value": "Administrative"},
        "caller": caller,
        "claims": {"appid": PORTAL} if claims is None else claims,
        "resourceId": resource_id,
    }


# --- an access token must never reach an error message ------------------------


def test_a_token_with_a_trailing_newline_is_stripped_before_use():
    http = FakeHttp([{"entries": []}])
    provider = gcp_backend.GcpProvider(
        project="my-project", http=http, cli=FakeCli(refuse_cli), env={"WHODID_GCP_TOKEN": SECRET + "\n"}
    )

    provider.search(make_query("my-vm"))

    assert http.calls[0]["token"] == SECRET


@pytest.mark.parametrize("bad", [SECRET + " extra", SECRET + "\r\nX-Injected: 1", SECRET + "\x00"])
def test_a_malformed_google_token_is_refused_without_being_quoted(bad):
    provider = gcp_backend.GcpProvider(
        project="my-project", http=FakeHttp([]), cli=FakeCli(refuse_cli), env={"WHODID_GCP_TOKEN": bad}
    )

    with pytest.raises(WhodidError) as raised:
        provider.search(make_query("my-vm"))

    assert "WHODID_GCP_TOKEN" in str(raised.value)
    assert "SECRET" not in str(raised.value)
    assert raised.value.__cause__ is None


def test_a_malformed_azure_token_is_refused_without_being_quoted():
    provider = azure_backend.AzureProvider(
        http=FakeHttp([]),
        cli=FakeCli(refuse_cli),
        env={"WHODID_AZURE_TOKEN": SECRET + "\r\nmore", "AZURE_SUBSCRIPTION_ID": SUB},
    )

    with pytest.raises(WhodidError) as raised:
        provider.search(make_query("web"))

    assert "WHODID_AZURE_TOKEN" in str(raised.value)
    assert "SECRET" not in str(raised.value)


def test_request_json_never_builds_a_header_from_a_malformed_token():
    with pytest.raises(_http.BadToken) as raised:
        _http.request_json("GET", "https://management.azure.com/x", SECRET + "\n\n evil")

    assert str(raised.value) == ""


@pytest.mark.parametrize("backend, name", [(gcp_backend.GcpProvider, "gcp"), (azure_backend.AzureProvider, "azure")])
def test_an_unexpected_transport_error_is_named_but_its_text_is_not_echoed(backend, name):
    http = FakeHttp([ValueError("Invalid header value b'Bearer " + SECRET + "'")])
    env = {"WHODID_GCP_TOKEN": "t", "WHODID_AZURE_TOKEN": "t", "AZURE_SUBSCRIPTION_ID": SUB}
    provider = backend(http=http, cli=FakeCli(refuse_cli), env=env)
    if name == "gcp":
        provider.project = "my-project"

    with pytest.raises(WhodidError) as raised:
        provider.search(make_query("web"))

    assert "ValueError" in str(raised.value)
    assert SECRET not in str(raised.value)


# --- an ARN lookup must not return a same-named resource of another service ---


def test_an_arn_lookup_ignores_a_same_named_resource_of_another_service():
    client, stubber = stub_client()
    expect_lookup(stubber, ROLE_ARN, [])
    expect_lookup(
        stubber,
        "deploy",
        [
            make_event("b1", "DeleteBucket", utc(2026, 11, 20), resource="deploy", resource_type="AWS::S3::Bucket"),
            make_event("r1", "AttachRolePolicy", utc(2026, 11, 10), resource="deploy", resource_type="AWS::IAM::Role"),
        ],
    )

    result = lookup_resource(client, [ROLE_ARN, "deploy"], utc(2026, 9, 1), NOW)

    assert [change.event_name for change in result.changes] == ["AttachRolePolicy"]
    assert result.changes[0].by_name is True


def test_an_arn_lookup_keeps_a_name_match_whose_type_is_unknown():
    client, stubber = stub_client()
    expect_lookup(stubber, ROLE_ARN, [])
    expect_lookup(
        stubber,
        "deploy",
        [make_event("x1", "UpdateSomething", utc(2026, 11, 20), resource="deploy", resource_type="AWS::NewService::Thing")],
    )

    result = lookup_resource(client, [ROLE_ARN, "deploy"], utc(2026, 9, 1), NOW)

    assert [change.event_id for change in result.changes] == ["x1"]


def test_a_lookup_by_plain_name_is_not_filtered_by_service():
    client, stubber = stub_client()
    expect_lookup(
        stubber,
        "deploy",
        [make_event("b1", "DeleteBucket", utc(2026, 11, 20), resource="deploy", resource_type="AWS::S3::Bucket")],
    )

    result = lookup_resource(client, ["deploy"], utc(2026, 9, 1), NOW)

    assert [change.event_id for change in result.changes] == ["b1"]


def test_the_table_says_which_resource_a_name_matched(capsys):
    client, stubber = stub_client()
    expect_lookup(stubber, ROLE_ARN, [])
    expect_lookup(
        stubber,
        "deploy",
        [make_event("u1", "DeleteUser", utc(2026, 11, 20), resource="deploy", resource_type="AWS::IAM::User")],
    )

    code = main([ROLE_ARN], factories=aws_factories(FakeContext({"us-east-1": client})), now=NOW, env={})
    lines = capsys.readouterr().out.splitlines()

    assert code == EXIT_FOUND
    assert lines[1] == "Matched by name: IAM::User deploy"
    assert lines[2] == ""


def test_an_exact_id_match_adds_no_matched_line(capsys):
    client, stubber = stub_client()
    expect_lookup(stubber, "sg-0abc1234def567890", [make_event("e1", "CreateSecurityGroup", utc(2026, 11, 20))])

    main(["sg-0abc1234def567890"], factories=aws_factories(FakeContext({"us-east-1": client})), now=NOW, env={})

    assert "Matched by name" not in capsys.readouterr().out


def test_an_azure_name_search_says_which_resource_matched(capsys):
    other = "/subscriptions/" + SUB + "/resourceGroups/other-team/providers/Microsoft.Web/sites/web"
    http = FakeHttp([{"value": [azure_record("e1", utc(2026, 11, 20), other)]}])
    cli = FakeCli(lambda command: json.dumps({"accessToken": "t", "subscription": SUB}))
    factories = {"azure": lambda args: azure_backend.AzureProvider(http=http, cli=cli, env={})}

    main(["--provider", "azure", "web"], factories=factories, now=NOW, env={})

    assert capsys.readouterr().out.splitlines()[1] == "Matched by name: other-team/sites/web"


# --- HOW ---------------------------------------------------------------------

CONSOLE_BACKEND_UA = "aws-internal/3 aws-sdk-java/1.12.488 Linux/5.10 OpenJDK_64-Bit_Server_VM/25 cfg/retry-mode/standard"


def test_a_console_action_sent_through_an_aws_sdk_is_still_the_console():
    assert classify_caller(SSO_ALICE, CONSOLE_BACKEND_UA, "true").label == "Console"


def test_console_credentials_do_not_hide_a_cli_or_a_script():
    cloudshell = CLI_UA + " exec-env/CloudShell"
    assert classify_caller(SSO_ALICE, cloudshell, "true").kind == "cli"
    assert classify_caller(SSO_ALICE, BOTO3_UA, "true").kind == "sdk"


def test_pulumi_is_reported_without_a_version_it_does_not_carry():
    assert classify_caller(IAM_USER_BOB, "APN/1.0 Pulumi/1.0 PulumiAws/6.13.0 aws-sdk-go-v2/1.24.0").label == "Pulumi"


def test_an_azure_user_recorded_by_object_id_is_not_called_a_service_principal():
    object_id = "99999999-8888-7777-6666-555555555555"
    claims = {"appid": PORTAL, "name": "Alice Example"}

    who, identity_type, how = azure_backend.describe_caller({"caller": object_id, "claims": claims})

    assert (who, identity_type, how.label) == ("Alice Example", "user", "Portal")


def test_an_azure_service_principal_is_still_a_service_principal():
    app = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    record = {"caller": "99999999-8888-7777-6666-555555555555", "claims": {"appid": app}}

    who, identity_type, how = azure_backend.describe_caller(record)

    assert (who, identity_type, how.label) == ("app " + app, "service-principal", "Service principal")


# --- Google Cloud matching and labels ------------------------------------------


@pytest.mark.parametrize(
    "resource_name, wanted, expected",
    [
        # A Cloud Run v1 name holds the project where a namespace would go.
        ("namespaces/my-proj/services/svc", "my-proj", False),
        ("namespaces/my-proj/services/svc", "svc", True),
        # Kubernetes names start with an API group and version.
        ("apps/v1/namespaces/default/deployments/web", "default", False),
        ("apps/v1/namespaces/default/deployments/web", "v1", False),
        ("apps/v1/namespaces/default/deployments/web", "web", True),
        ("core/v1/namespaces/default", "default", True),
    ],
)
def test_google_names_do_not_match_namespaces_or_api_versions(resource_name, wanted, expected):
    assert gcp_backend.resource_matches(resource_name, wanted) is expected


def test_an_admin_activity_entry_is_a_change_whatever_permission_it_checked():
    entry = gcp_entry(
        "i1",
        "SetIamPolicy",
        utc(2026, 11, 20),
        payload={"authorizationInfo": [{"permission": "x.getIamPolicy", "permissionType": "ADMIN_READ"}]},
    )

    assert gcp_backend.parse_entry(entry).read_only is False


def test_a_failed_operation_is_failed_even_when_its_records_arrive_out_of_order():
    when = utc(2026, 11, 20)
    opening = gcp_entry("i1", "v1.compute.instances.insert", when, operation={"id": "op-1", "first": True})
    closing = gcp_entry(
        "i2",
        "v1.compute.instances.insert",
        when,
        operation={"id": "op-1", "last": True},
        payload={"status": {"code": 8, "message": "Quota exceeded"}},
    )

    changes = gcp_backend.merge_operations([opening, closing])

    assert len(changes) == 1
    assert changes[0].error_code == "RESOURCE_EXHAUSTED"


def test_a_google_url_that_names_nothing_is_an_error_not_a_search():
    provider = gcp_backend.GcpProvider(
        project="my-project", http=FakeHttp([]), cli=FakeCli(refuse_cli), env={"WHODID_GCP_TOKEN": "t"}
    )

    with pytest.raises(WhodidError, match="does not name a resource"):
        provider.search(make_query("https://www.googleapis.com/"))


# --- nothing the audit log says may crash or rewrite the terminal --------------


def test_control_characters_from_the_audit_log_never_reach_the_terminal():
    client, stubber = stub_client()
    expect_lookup(
        stubber,
        "sg-0abc1234def567890",
        [make_event("e1", "CreateSecurityGroup", utc(2026, 11, 20), user_agent="x\x1b[2K\x1b[1A\rspoofed row")],
    )
    result = lookup_resource(client, ["sg-0abc1234def567890"], utc(2026, 9, 1), NOW)

    table = render_table(result.changes)

    assert "\x1b" not in table and "\r" not in table
    assert len(table.splitlines()) == 2


@pytest.mark.parametrize(
    "detail",
    [
        {"userAgent": 5},
        {"userAgent": ["a"], "userIdentity": {"type": "AssumedRole", "sessionContext": "x"}},
        {"userIdentity": "nobody"},
    ],
)
def test_odd_cloudtrail_shapes_are_read_without_a_crash(detail):
    client, stubber = stub_client()
    event = make_event("e1", "CreateSecurityGroup", utc(2026, 11, 20))
    event["CloudTrailEvent"] = json.dumps(detail)
    expect_lookup(stubber, "sg-0abc1234def567890", [event])

    result = lookup_resource(client, ["sg-0abc1234def567890"], utc(2026, 9, 1), NOW)

    assert len(result.changes) == 1


def test_an_assumed_role_without_a_session_issuer_still_gets_a_name():
    identity = {"type": "AssumedRole", "arn": "arn:aws:sts::123456789012:assumed-role/ci/run-1", "sessionContext": "x"}

    assert describe_identity(identity) == "ci/run-1"


@pytest.mark.parametrize("body", [{"entries": 5}, {"entries": [None, 7]}, {}])
def test_odd_google_responses_mean_no_results(body):
    provider = gcp_backend.GcpProvider(
        project="my-project", http=FakeHttp([body]), cli=FakeCli(refuse_cli), env={"WHODID_GCP_TOKEN": "t"}
    )

    assert provider.search(make_query("my-vm")).result.changes == []


def test_odd_google_entries_are_read_without_a_crash():
    entry = gcp_entry(
        "i1",
        "v1.compute.instances.stop",
        utc(2026, 11, 20),
        log="data_access",
        payload={"authorizationInfo": 5, "requestMetadata": {"callerSuppliedUserAgent": 9}},
    )

    change = gcp_backend.parse_entry(entry)

    assert change.user_agent is None
    assert change.how_label == "Unknown"


@pytest.mark.parametrize("body", [{"value": 5}, {"value": [None, "x"]}, {}])
def test_odd_azure_responses_mean_no_results(body):
    provider = azure_backend.AzureProvider(
        http=FakeHttp([body]),
        cli=FakeCli(refuse_cli),
        env={"WHODID_AZURE_TOKEN": "t", "AZURE_SUBSCRIPTION_ID": SUB},
    )

    assert provider.search(make_query("web")).result.changes == []


@pytest.mark.parametrize("stamp", ["2026-11-20T10:00:00+99:00", "2026-11-20T10:00:00-24:00"])
def test_an_impossible_utc_offset_does_not_crash_the_parser(stamp):
    assert parse_timestamp(stamp) == EPOCH


def test_a_cli_that_cannot_be_started_is_a_cli_failure(monkeypatch):
    def cannot_start(*args, **kwargs):
        raise PermissionError("not executable")

    monkeypatch.setattr(_http.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(_http, "_run", cannot_start)

    with pytest.raises(_http.CliFailed, match="could not be started"):
        _http.run_cli(["az", "account", "show"])


class Exploding:
    """A back end that fails in a way nobody planned for."""

    name = "aws"
    label = "AWS"
    max_days = 90

    def search(self, query):
        raise TypeError("secret detail " + SECRET)


def test_a_bug_is_reported_in_one_line_without_a_traceback_or_its_text(capsys):
    code = main(["my-thing"], factories={"aws": lambda args: Exploding()}, now=NOW, env={})
    captured = capsys.readouterr()

    assert code == EXIT_ERROR
    assert captured.out == ""
    assert "unexpected error (TypeError)" in captured.err
    assert "Traceback" not in captured.err and SECRET not in captured.err


def test_the_debug_switch_lets_the_traceback_through():
    with pytest.raises(TypeError):
        main(["my-thing"], factories={"aws": lambda args: Exploding()}, now=NOW, env={"WHODID_DEBUG": "1"})


def test_a_closed_pipe_is_not_an_error(monkeypatch, capsys):
    class ClosedPipe:
        name = "aws"
        label = "AWS"
        max_days = 90

        def search(self, query):
            raise BrokenPipeError()

    code = main(["my-thing"], factories={"aws": lambda args: ClosedPipe()}, now=NOW, env={})

    assert code == EXIT_FOUND
    assert "Traceback" not in capsys.readouterr().err


@pytest.mark.parametrize("resource", ["/", "//", " / "])
def test_a_resource_made_only_of_slashes_is_rejected(resource, capsys):
    with pytest.raises(SystemExit) as raised:
        main(["--provider", "azure", resource], factories={}, now=NOW, env={})

    assert raised.value.code == 2
    assert "resource must not be empty" in capsys.readouterr().err


def test_nothing_found_is_still_exit_status_one(capsys):
    client, stubber = stub_client()
    expect_lookup(stubber, "sg-0abc1234def567890", [])

    code = main(["sg-0abc1234def567890"], factories=aws_factories(FakeContext({"us-east-1": client})), now=NOW, env={})

    assert code == EXIT_NOTHING
