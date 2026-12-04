import json
import subprocess
import sys

import pytest

from helpers import (
    CONSOLE_UA,
    ROLE_CI,
    SSO_ALICE,
    TERRAFORM_UA,
    FakeContext,
    aws_factories,
    expect_lookup,
    make_event,
    stub_client,
    utc,
)
from whodid.cli import EXIT_ERROR, EXIT_FOUND, EXIT_NOTHING, main

NOW = utc(2026, 12, 1)


def three_changes():
    return [
        make_event("e3", "AuthorizeSecurityGroupIngress", utc(2026, 11, 30, 14, 2), identity=SSO_ALICE, user_agent=CONSOLE_UA),
        make_event("e2", "ModifySecurityGroupRules", utc(2026, 11, 12, 9, 41), identity=ROLE_CI, user_agent=TERRAFORM_UA),
        make_event("e1", "CreateSecurityGroup", utc(2026, 9, 3, 17, 20)),
    ]


def run(argv, context, capsys):
    code = main(argv, factories=aws_factories(context), now=NOW, env={})
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_table_lists_changes_newest_first(capsys):
    client, stubber = stub_client()
    expect_lookup(stubber, "sg-0abc1234def567890", three_changes())

    code, out, err = run(["sg-0abc1234def567890"], FakeContext({"us-east-1": client}), capsys)

    assert code == EXIT_FOUND
    assert err == ""
    lines = out.splitlines()
    assert lines[0] == "sg-0abc1234def567890 - AWS us-east-1 - last 90 days - 3 events"
    assert lines[2].split() == ["WHEN", "(UTC)", "WHO", "EVENT", "HOW"]
    assert lines[3].split() == [
        "2026-11-30", "14:02", "alice@example.com", "(SSO", "AdministratorAccess)",
        "AuthorizeSecurityGroupIngress", "Console",
    ]
    assert lines[4].split() == [
        "2026-11-12", "09:41", "ci-deploy/github-actions", "ModifySecurityGroupRules", "Terraform", "1.5.7",
    ]
    assert lines[5].split() == ["2026-09-03", "17:20", "bob", "CreateSecurityGroup", "AWS", "CLI", "2.15.0"]
    assert "REGION" not in out


def test_json_output_is_machine_readable(capsys):
    client, stubber = stub_client()
    expect_lookup(stubber, "sg-0abc1234def567890", three_changes())

    code, out, _ = run(["sg-0abc1234def567890", "--json"], FakeContext({"us-east-1": client}), capsys)

    assert code == EXIT_FOUND
    data = json.loads(out)
    assert [item["event_name"] for item in data] == [
        "AuthorizeSecurityGroupIngress",
        "ModifySecurityGroupRules",
        "CreateSecurityGroup",
    ]
    assert data[0]["who"] == "alice@example.com (SSO AdministratorAccess)"
    assert data[0]["how"] == "console"
    assert data[1]["how"] == "terraform"
    assert data[2]["time"] == "2026-09-03T17:20:00Z"


def test_profile_and_region_options_reach_the_aws_context(capsys):
    client, stubber = stub_client("eu-west-1")
    expect_lookup(stubber, "sg-0abc1234def567890", three_changes())
    context = FakeContext({"eu-west-1": client})

    code, out, _ = run(["sg-0abc1234def567890", "--profile", "prod", "--region", "eu-west-1"], context, capsys)

    assert code == EXIT_FOUND
    assert (context.profile, context.region_arg, context.requested) == ("prod", "eu-west-1", ["eu-west-1"])
    assert "sg-0abc1234def567890 - AWS eu-west-1 -" in out


def test_region_is_taken_from_an_arn(capsys):
    arn = "arn:aws:ec2:eu-west-1:123456789012:security-group/sg-0abc1234def567890"
    client, stubber = stub_client("eu-west-1")
    expect_lookup(stubber, arn, [])
    expect_lookup(stubber, "sg-0abc1234def567890", three_changes())
    context = FakeContext({"eu-west-1": client}, default_region="us-east-1")

    code, _, _ = run([arn], context, capsys)

    assert code == EXIT_FOUND
    assert context.requested == ["eu-west-1"]


def test_hidden_read_only_and_failed_events_are_mentioned(capsys):
    client, stubber = stub_client()
    events = three_changes() + [
        make_event("r1", "DescribeSecurityGroups", utc(2026, 11, 29), read_only=True),
        make_event("r2", "DescribeSecurityGroupRules", utc(2026, 11, 28), read_only=True),
        make_event("f1", "DeleteSecurityGroup", utc(2026, 11, 27), error_code="Client.UnauthorizedOperation"),
    ]
    expect_lookup(stubber, "sg-0abc1234def567890", events)

    code, out, _ = run(["sg-0abc1234def567890"], FakeContext({"us-east-1": client}), capsys)

    assert code == EXIT_FOUND
    assert "DescribeSecurityGroups" not in out
    assert "DeleteSecurityGroup" not in out
    assert "2 read-only events hidden (--include-read-only to show)" in out
    assert "1 failed call hidden (--include-failed to show)" in out


def test_include_flags_show_read_only_and_failed_events(capsys):
    client, stubber = stub_client()
    events = [
        make_event("r1", "DescribeSecurityGroups", utc(2026, 11, 29), read_only=True),
        make_event("f1", "DeleteSecurityGroup", utc(2026, 11, 27), error_code="Client.UnauthorizedOperation"),
    ]
    expect_lookup(stubber, "sg-0abc1234def567890", events)

    code, out, _ = run(
        ["sg-0abc1234def567890", "--include-read-only", "--include-failed"],
        FakeContext({"us-east-1": client}),
        capsys,
    )

    assert code == EXIT_FOUND
    assert "DescribeSecurityGroups" in out
    assert "DeleteSecurityGroup (failed: Client.UnauthorizedOperation)" in out
    assert "hidden" not in out


def test_limit_keeps_only_the_newest_events(capsys):
    client, stubber = stub_client()
    expect_lookup(stubber, "sg-0abc1234def567890", three_changes())

    code, out, _ = run(["sg-0abc1234def567890", "--limit", "1"], FakeContext({"us-east-1": client}), capsys)

    assert code == EXIT_FOUND
    assert "AuthorizeSecurityGroupIngress" in out
    assert "CreateSecurityGroup" not in out
    assert "1 event" in out.splitlines()[0]


def test_no_events_explains_what_to_check(capsys):
    client, stubber = stub_client("eu-west-1")
    expect_lookup(stubber, "my-role", [])

    code, out, err = run(["my-role", "--days", "7"], FakeContext({"eu-west-1": client}, "eu-west-1"), capsys)

    assert code == EXIT_NOTHING
    assert err == ""
    assert "No changes found for my-role in AWS eu-west-1 (last 7 days)." in out
    assert "--region us-east-1" in out
    assert "--all-regions" in out


def test_no_events_but_hidden_read_only_ones_are_pointed_out(capsys):
    client, stubber = stub_client()
    expect_lookup(stubber, "my-bucket", [make_event("r1", "GetBucketAcl", utc(2026, 11, 29), read_only=True)])

    code, out, _ = run(["my-bucket"], FakeContext({"us-east-1": client}), capsys)

    assert code == EXIT_NOTHING
    assert "1 read-only event hidden (--include-read-only to show)" in out
    assert "--region us-east-1" not in out  # already searching us-east-1


def test_no_events_as_json_is_an_empty_list(capsys):
    client, stubber = stub_client()
    expect_lookup(stubber, "sg-missing", [])

    code, out, _ = run(["sg-missing", "--json"], FakeContext({"us-east-1": client}), capsys)

    assert code == EXIT_NOTHING
    assert json.loads(out) == []


def test_access_denied_names_the_missing_permission(capsys):
    client, stubber = stub_client()
    stubber.add_client_error(
        "lookup_events",
        service_error_code="AccessDeniedException",
        service_message=(
            "User: arn:aws:iam::123456789012:user/bob is not authorized to perform: "
            "cloudtrail:LookupEvents"
        ),
        http_status_code=400,
    )

    code, out, err = run(["sg-0abc1234def567890"], FakeContext({"us-east-1": client}), capsys)

    assert code == EXIT_ERROR
    assert out == ""
    assert "Access denied" in err
    assert "cloudtrail:LookupEvents in us-east-1" in err
    assert "AWSCloudTrail_ReadOnlyAccess" in err
    assert "user/bob is not authorized" in err
    assert "Traceback" not in err


def test_expired_credentials_are_explained(capsys):
    client, stubber = stub_client()
    stubber.add_client_error(
        "lookup_events",
        service_error_code="ExpiredTokenException",
        service_message="The security token included in the request is expired",
        http_status_code=400,
    )

    code, _, err = run(["sg-0abc1234def567890"], FakeContext({"us-east-1": client}), capsys)

    assert code == EXIT_ERROR
    assert "credentials have expired" in err


def test_missing_credentials_are_explained(capsys):
    # The real AwsContext, in an environment with no credentials anywhere
    # (see conftest). botocore fails while signing, before any network call.
    code = main(["sg-0abc1234def567890", "--region", "us-east-1"], now=NOW, env={})
    captured = capsys.readouterr()

    assert code == EXIT_ERROR
    assert captured.out == ""
    assert "No AWS credentials found." in captured.err
    assert "aws sso login" in captured.err
    assert "Traceback" not in captured.err


def test_missing_region_is_explained(capsys):
    code = main(["sg-0abc1234def567890"], now=NOW, env={})
    captured = capsys.readouterr()

    assert code == EXIT_ERROR
    assert "No AWS region configured." in captured.err
    assert "--region" in captured.err


def test_unknown_profile_is_explained(capsys):
    code = main(["sg-0abc1234def567890", "--profile", "does-not-exist", "--region", "us-east-1"], now=NOW, env={})
    captured = capsys.readouterr()

    assert code == EXIT_ERROR
    assert "does-not-exist" in captured.err
    assert "Traceback" not in captured.err


def test_all_regions_merges_results_and_shows_the_region(capsys):
    east, east_stub = stub_client("us-east-1")
    west, west_stub = stub_client("eu-west-1")
    expect_lookup(east_stub, "shared-name", [make_event("e1", "CreateBucket", utc(2026, 10, 1), region="us-east-1")])
    expect_lookup(
        west_stub,
        "shared-name",
        [
            make_event("e3", "PutBucketPolicy", utc(2026, 11, 20), region="eu-west-1"),
            make_event("e2", "CreateBucket", utc(2026, 9, 15), region="eu-west-1"),
        ],
    )
    context = FakeContext({"us-east-1": east, "eu-west-1": west})

    code, out, err = run(["shared-name", "--all-regions"], context, capsys)

    assert code == EXIT_FOUND
    assert err == ""
    lines = out.splitlines()
    assert lines[0] == "shared-name - AWS all regions - last 90 days - 3 events"
    assert lines[2].split()[-1] == "REGION"
    assert [line.split()[-1] for line in lines[3:6]] == ["eu-west-1", "us-east-1", "eu-west-1"]
    assert [line.split()[0] for line in lines[3:6]] == ["2026-11-20", "2026-10-01", "2026-09-15"]


def test_all_regions_skips_a_region_that_fails(capsys):
    east, east_stub = stub_client("us-east-1")
    optin, optin_stub = stub_client("me-south-1")
    expect_lookup(east_stub, "sg-0abc1234def567890", three_changes())
    optin_stub.add_client_error(
        "lookup_events",
        service_error_code="UnrecognizedClientException",
        service_message="The security token included in the request is invalid",
        http_status_code=400,
    )
    context = FakeContext({"us-east-1": east, "me-south-1": optin})

    code, out, err = run(["sg-0abc1234def567890", "--all-regions"], context, capsys)

    assert code == EXIT_FOUND
    assert "3 events" in out
    assert "Skipped 1 region(s) not enabled for this account: me-south-1" in err
    assert "may be incomplete" not in err


def test_all_regions_reports_the_error_when_every_region_fails(capsys):
    clients = {}
    for region in ("us-east-1", "eu-west-1"):
        client, stubber = stub_client(region)
        stubber.add_client_error(
            "lookup_events",
            service_error_code="AccessDeniedException",
            service_message="not authorized to perform: cloudtrail:LookupEvents",
            http_status_code=400,
        )
        clients[region] = client

    code, out, err = run(["sg-0abc1234def567890", "--all-regions"], FakeContext(clients), capsys)

    assert code == EXIT_ERROR
    assert out == ""
    assert "Access denied" in err


@pytest.mark.parametrize(
    "argv",
    [
        ["sg-0abc1234def567890", "--days", "0"],
        ["sg-0abc1234def567890", "--days", "91"],
        ["sg-0abc1234def567890", "--limit", "0"],
        ["sg-0abc1234def567890", "--region", "us-east-1", "--all-regions"],
        [],
    ],
)
def test_bad_arguments_are_rejected_before_any_aws_call(argv, capsys):
    context = FakeContext({})
    with pytest.raises(SystemExit) as exit_info:
        main(argv, factories=aws_factories(context), now=NOW, env={})

    assert exit_info.value.code == 2
    assert context.requested == []


def test_help_lists_the_options_for_every_cloud(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["--help"])

    assert exit_info.value.code == 0
    out = capsys.readouterr().out
    assert "--provider" in out
    assert "--all-regions" in out
    assert "--subscription" in out
    assert "--project" in out


def test_real_context_lists_regions_from_bundled_data_without_a_network_call():
    from whodid.providers.aws import AwsContext

    context = AwsContext(region="us-east-1")

    assert context.default_region == "us-east-1"
    regions = context.all_regions()
    assert "us-east-1" in regions and "eu-west-1" in regions
    assert not any(region.startswith("cn-") for region in regions)


def test_module_can_be_run_with_python_dash_m():
    result = subprocess.run(
        [sys.executable, "-m", "whodid", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0
    assert result.stdout.strip().startswith("whodid ")


# --- regressions found in pre-publication review -----------------------------


def test_same_named_resources_of_different_types_are_told_apart(capsys):
    """A role and a function both called "deploy" must not look like one resource."""
    client, stubber = stub_client()
    expect_lookup(
        stubber,
        "deploy",
        [
            make_event("e2", "DeleteFunction20150331", utc(2026, 11, 30), resource="deploy", resource_type="AWS::Lambda::Function"),
            make_event("e1", "AttachRolePolicy", utc(2026, 11, 1), resource="deploy", resource_type="AWS::IAM::Role"),
        ],
    )

    code, out, _ = run(["deploy", "--provider", "aws"], FakeContext({"us-east-1": client}), capsys)

    assert code == EXIT_FOUND
    lines = out.splitlines()
    assert lines[2].split() == ["WHEN", "(UTC)", "WHO", "EVENT", "RESOURCE", "HOW"]
    assert "Lambda::Function deploy" in lines[3]
    assert "IAM::Role deploy" in lines[4]


def test_a_global_service_arn_is_searched_in_us_east_1(capsys):
    arn = "arn:aws:iam::123456789012:role/deploy"
    client, stubber = stub_client("us-east-1")
    expect_lookup(stubber, arn, [])
    expect_lookup(stubber, "deploy", [make_event("e1", "AttachRolePolicy", utc(2026, 11, 1), resource="deploy", resource_type="AWS::IAM::Role")])
    context = FakeContext({"us-east-1": client}, default_region="eu-west-1")

    code, _, _ = run([arn], context, capsys)

    assert code == EXIT_FOUND
    assert context.requested == ["us-east-1"]


def test_json_with_nothing_found_keeps_stdout_clean_and_explains_on_stderr(capsys):
    client, stubber = stub_client("eu-west-1")
    expect_lookup(stubber, "my-role", [])

    code, out, err = run(["my-role", "--json"], FakeContext({"eu-west-1": client}, "eu-west-1"), capsys)

    assert code == EXIT_NOTHING
    assert json.loads(out) == []
    assert "no changes found for my-role in AWS eu-west-1" in err
    assert "--region us-east-1" in err
    assert "No --provider was given, so AWS was assumed" in err


def test_json_reports_hidden_events_on_stderr(capsys):
    client, stubber = stub_client()
    expect_lookup(stubber, "my-bucket", [make_event("r1", "GetBucketAcl", utc(2026, 11, 29), read_only=True)])

    code, out, err = run(["my-bucket", "--json"], FakeContext({"us-east-1": client}), capsys)

    assert json.loads(out) == []
    assert "1 read-only event hidden" in err
    assert "spelled" not in err and "exactly" not in err  # the name was right


def test_hidden_counts_are_a_lower_bound_when_limit_stops_the_search(capsys):
    client, stubber = stub_client()
    events = [
        make_event("r1", "DescribeSecurityGroups", utc(2026, 11, 30), read_only=True),
        make_event("e1", "CreateSecurityGroup", utc(2026, 11, 1)),
        make_event("r2", "DescribeSecurityGroups", utc(2026, 10, 1), read_only=True),
    ]
    expect_lookup(stubber, "sg-0abc1234def567890", events)

    code, out, _ = run(["sg-0abc1234def567890", "-n", "1"], FakeContext({"us-east-1": client}), capsys)

    assert code == EXIT_FOUND
    assert "at least 1 read-only event hidden" in out


def test_a_failing_region_is_named_with_its_reason(capsys):
    east, east_stub = stub_client("us-east-1")
    west, west_stub = stub_client("eu-west-1")
    expect_lookup(east_stub, "sg-0abc1234def567890", three_changes())
    west_stub.add_client_error("lookup_events", service_error_code="ThrottlingException", http_status_code=400)

    code, out, err = run(
        ["sg-0abc1234def567890", "--all-regions"], FakeContext({"us-east-1": east, "eu-west-1": west}), capsys
    )

    assert code == EXIT_FOUND
    assert "Could not search 1 region(s), so results may be incomplete: eu-west-1 (ThrottlingException)" in err


def test_the_page_cap_warning_reaches_the_user(capsys, monkeypatch):
    monkeypatch.setattr("whodid.providers.aws.MAX_PAGES", 1)
    client, stubber = stub_client()
    expect_lookup(stubber, "sg-0abc1234def567890", three_changes(), next_token="more")

    code, out, err = run(["sg-0abc1234def567890"], FakeContext({"us-east-1": client}), capsys)

    assert code == EXIT_FOUND
    assert "older events were not read" in err


def test_ctrl_c_exits_quietly(capsys):
    class Interrupted:
        name, label, max_days = "aws", "AWS", 90

        def search(self, query):
            raise KeyboardInterrupt

    code = main(["sg-0abc1234def567890"], factories={"aws": lambda args: Interrupted()}, now=NOW, env={})
    captured = capsys.readouterr()

    assert code == 130
    assert captured.err.strip() == "whodid: interrupted"


def test_an_error_after_assuming_aws_says_aws_was_assumed(capsys):
    client, stubber = stub_client()
    stubber.add_client_error("lookup_events", service_error_code="AccessDeniedException", http_status_code=400)

    code, _, err = run(["my-nsg"], FakeContext({"us-east-1": client}), capsys)

    assert code == EXIT_ERROR
    assert "No --provider was given, so AWS was assumed." in err

    # Not said when the cloud was detected from the id.
    stubber.add_client_error("lookup_events", service_error_code="AccessDeniedException", http_status_code=400)
    code, _, err = run(["sg-0abc1234def567890"], FakeContext({"us-east-1": client}), capsys)
    assert "was assumed" not in err


def test_the_short_provider_flag_is_gone_so_it_cannot_be_confused_with_profile(capsys):
    with pytest.raises(SystemExit):
        main(["-P", "azure", "my-nsg"], factories=aws_factories(FakeContext({})), now=NOW, env={})
