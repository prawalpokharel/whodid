from datetime import timedelta

import pytest

from helpers import (
    CONSOLE_UA,
    ROLE_CI,
    SSO_ALICE,
    TERRAFORM_UA,
    expect_lookup,
    make_event,
    stub_client,
    utc,
)
from whodid.providers.aws import arn_region, candidate_names, lookup_resource, parse_event

END = utc(2026, 12, 1)
START = END - timedelta(days=90)


def test_parse_event_extracts_who_when_and_how():
    raw = make_event(
        "e1",
        "AuthorizeSecurityGroupIngress",
        utc(2026, 11, 30, 14, 2),
        identity=SSO_ALICE,
        user_agent=CONSOLE_UA,
    )
    change = parse_event(raw, region="us-east-1")

    assert change.who == "alice@example.com (SSO AdministratorAccess)"
    assert change.identity_type == "AssumedRole"
    assert change.event_name == "AuthorizeSecurityGroupIngress"
    assert change.how == "console"
    assert change.time == utc(2026, 11, 30, 14, 2)
    assert change.region == "us-east-1"
    assert change.source_ip == "203.0.113.10"
    assert change.read_only is False
    assert change.error_code is None
    assert change.resources == [{"type": "AWS::EC2::SecurityGroup", "name": "sg-0abc1234def567890"}]


def test_parse_event_survives_a_broken_cloudtrail_payload():
    raw = make_event("e1", "CreateSecurityGroup", utc(2026, 11, 1))
    raw["CloudTrailEvent"] = "{not json"
    change = parse_event(raw, region="eu-west-1")

    assert change.who == "bob"  # falls back to the event's Username
    assert change.how == "unknown"
    assert change.region == "eu-west-1"


def test_to_dict_is_json_friendly():
    change = parse_event(make_event("e1", "CreateSecurityGroup", utc(2026, 11, 1, 9, 30)))
    data = change.to_dict()

    assert data["time"] == "2026-11-01T09:30:00Z"
    assert data["event_id"] == "e1"
    assert data["how"] == "cli"
    assert data["provider"] == "aws"


def test_follows_pagination_and_returns_newest_first():
    client, stubber = stub_client()
    expect_lookup(
        stubber,
        "sg-0abc1234def567890",
        [make_event("e3", "AuthorizeSecurityGroupIngress", utc(2026, 11, 30), identity=SSO_ALICE, user_agent=CONSOLE_UA)],
        next_token="page-2",
    )
    expect_lookup(
        stubber,
        "sg-0abc1234def567890",
        [
            make_event("e2", "ModifySecurityGroupRules", utc(2026, 11, 12), identity=ROLE_CI, user_agent=TERRAFORM_UA),
            make_event("e1", "CreateSecurityGroup", utc(2026, 9, 3)),
        ],
        after_token="page-2",
    )

    result = lookup_resource(client, ["sg-0abc1234def567890"], START, END)

    assert [c.event_id for c in result.changes] == ["e3", "e2", "e1"]
    assert [c.how for c in result.changes] == ["console", "terraform", "cli"]
    stubber.assert_no_pending_responses()


def test_read_only_events_are_hidden_by_default_and_counted():
    client, stubber = stub_client()
    events = [
        make_event("e2", "DescribeSecurityGroups", utc(2026, 11, 20), read_only=True),
        make_event("e1", "CreateSecurityGroup", utc(2026, 11, 1)),
    ]
    expect_lookup(stubber, "sg-0abc1234def567890", events)

    result = lookup_resource(client, ["sg-0abc1234def567890"], START, END)

    assert [c.event_name for c in result.changes] == ["CreateSecurityGroup"]
    assert result.hidden_read_only == 1


def test_read_only_events_can_be_included():
    client, stubber = stub_client()
    events = [
        make_event("e2", "DescribeSecurityGroups", utc(2026, 11, 20), read_only=True),
        make_event("e1", "CreateSecurityGroup", utc(2026, 11, 1)),
    ]
    expect_lookup(stubber, "sg-0abc1234def567890", events)

    result = lookup_resource(client, ["sg-0abc1234def567890"], START, END, include_read_only=True)

    assert [c.event_name for c in result.changes] == ["DescribeSecurityGroups", "CreateSecurityGroup"]
    assert result.hidden_read_only == 0


def test_failed_calls_are_hidden_by_default_and_counted():
    client, stubber = stub_client()
    events = [
        make_event("e2", "DeleteSecurityGroup", utc(2026, 11, 20), error_code="Client.UnauthorizedOperation"),
        make_event("e1", "CreateSecurityGroup", utc(2026, 11, 1)),
    ]
    expect_lookup(stubber, "sg-0abc1234def567890", events)

    hidden = lookup_resource(client, ["sg-0abc1234def567890"], START, END)
    assert [c.event_name for c in hidden.changes] == ["CreateSecurityGroup"]
    assert hidden.hidden_failed == 1

    expect_lookup(stubber, "sg-0abc1234def567890", events)
    shown = lookup_resource(client, ["sg-0abc1234def567890"], START, END, include_failed=True)
    assert shown.changes[0].error_code == "Client.UnauthorizedOperation"
    assert shown.hidden_failed == 0


def test_limit_stops_before_requesting_the_next_page():
    client, stubber = stub_client()
    expect_lookup(
        stubber,
        "sg-0abc1234def567890",
        [
            make_event("e3", "AuthorizeSecurityGroupIngress", utc(2026, 11, 30)),
            make_event("e2", "ModifySecurityGroupRules", utc(2026, 11, 12)),
        ],
        next_token="page-2",
    )
    # No second page is queued: asking for it would make the stubber raise.

    result = lookup_resource(client, ["sg-0abc1234def567890"], START, END, limit=1)

    assert [c.event_id for c in result.changes] == ["e3"]
    stubber.assert_no_pending_responses()


def test_an_arn_is_also_looked_up_by_its_short_name_without_duplicates():
    arn = "arn:aws:ec2:us-east-1:123456789012:security-group/sg-0abc1234def567890"
    client, stubber = stub_client()
    shared = make_event("e1", "CreateSecurityGroup", utc(2026, 11, 1))
    expect_lookup(stubber, arn, [shared])
    expect_lookup(
        stubber,
        "sg-0abc1234def567890",
        [make_event("e2", "AuthorizeSecurityGroupIngress", utc(2026, 11, 5)), shared],
    )

    result = lookup_resource(client, candidate_names(arn), START, END)

    assert [c.event_id for c in result.changes] == ["e2", "e1"]
    stubber.assert_no_pending_responses()


def test_no_events_gives_an_empty_result():
    client, stubber = stub_client()
    expect_lookup(stubber, "sg-missing", [])

    result = lookup_resource(client, ["sg-missing"], START, END)

    assert result.changes == []
    assert result.hidden_read_only == 0


@pytest.mark.parametrize(
    "resource, expected",
    [
        ("sg-0abc1234def567890", ["sg-0abc1234def567890"]),
        ("my-bucket", ["my-bucket"]),
        ("arn:aws:s3:::my-bucket", ["arn:aws:s3:::my-bucket", "my-bucket"]),
        (
            "arn:aws:iam::123456789012:role/service/deploy",
            ["arn:aws:iam::123456789012:role/service/deploy", "deploy"],
        ),
        (
            "arn:aws:lambda:eu-west-1:123456789012:function:resize",
            ["arn:aws:lambda:eu-west-1:123456789012:function:resize", "resize"],
        ),
        # No short name is guessed from a version, alias, wildcard or object key:
        # it would search for a different resource.
        (
            "arn:aws:lambda:eu-west-1:123456789012:function:resize:3",
            ["arn:aws:lambda:eu-west-1:123456789012:function:resize:3"],
        ),
        (
            "arn:aws:lambda:eu-west-1:123456789012:function:resize:PROD",
            ["arn:aws:lambda:eu-west-1:123456789012:function:resize:PROD"],
        ),
        ("arn:aws:s3:::my-bucket/logs/2026/file.txt", ["arn:aws:s3:::my-bucket/logs/2026/file.txt"]),
        (
            "arn:aws:logs:eu-west-1:123456789012:log-group:/aws/lambda/foo:*",
            ["arn:aws:logs:eu-west-1:123456789012:log-group:/aws/lambda/foo:*"],
        ),
    ],
)
def test_candidate_names(resource, expected):
    assert candidate_names(resource) == expected


@pytest.mark.parametrize(
    "resource, expected",
    [
        ("arn:aws:ec2:eu-west-1:123456789012:instance/i-0123", "eu-west-1"),
        ("arn:aws:s3:::my-bucket", None),
        # Global services have no region in the ARN; their events are in us-east-1.
        ("arn:aws:iam::123456789012:role/deploy", "us-east-1"),
        ("arn:aws:cloudfront::123456789012:distribution/E123", "us-east-1"),
        ("arn:aws-cn:iam::123456789012:role/deploy", None),
        ("ARN:aws:ec2:eu-west-1:123456789012:instance/i-0123", "eu-west-1"),
        ("sg-0abc1234def567890", None),
    ],
)
def test_arn_region(resource, expected):
    assert arn_region(resource) == expected


# --- regressions found in pre-publication review -----------------------------


def test_an_arn_with_a_limit_returns_the_newest_event_across_both_names():
    """The ARN and the short name are separate lookups; the newest may be in either."""
    arn = "arn:aws:ec2:us-east-1:123456789012:security-group/sg-0abc1234def567890"
    client, stubber = stub_client()
    expect_lookup(stubber, arn, [make_event("old", "CreateSecurityGroup", utc(2026, 9, 3))])
    expect_lookup(
        stubber,
        "sg-0abc1234def567890",
        [make_event("new", "AuthorizeSecurityGroupIngress", utc(2026, 11, 30))],
    )

    result = lookup_resource(client, candidate_names(arn), START, END, limit=1)

    assert [c.event_id for c in result.changes] == ["new"]
    stubber.assert_no_pending_responses()


def test_the_page_cap_stops_the_search_and_says_so():
    client, stubber = stub_client()
    expect_lookup(
        stubber,
        "busy-bucket",
        [make_event("r1", "GetBucketAcl", utc(2026, 11, 30), read_only=True, resource="busy-bucket")],
        next_token="page-2",
    )

    result = lookup_resource(client, ["busy-bucket"], START, END, max_pages=1)

    assert result.capped is True
    assert result.hidden_read_only == 1
    stubber.assert_no_pending_responses()


def test_the_page_cap_is_not_reported_when_the_log_was_read_to_the_end():
    client, stubber = stub_client()
    expect_lookup(stubber, "quiet-bucket", [make_event("e1", "CreateBucket", utc(2026, 11, 30), resource="quiet-bucket")])

    assert lookup_resource(client, ["quiet-bucket"], START, END, max_pages=1).capped is False


def test_the_matched_resource_and_request_are_recorded():
    raw = make_event("e1", "AuthorizeSecurityGroupIngress", utc(2026, 11, 30))
    detail = __import__("json").loads(raw["CloudTrailEvent"])
    detail["requestParameters"] = {"groupId": "sg-0abc1234def567890", "ipPermissions": {"items": [{"fromPort": 22}]}}
    raw["CloudTrailEvent"] = __import__("json").dumps(detail)

    change = parse_event(raw, "us-east-1", ["sg-0abc1234def567890"])

    assert change.target == "EC2::SecurityGroup sg-0abc1234def567890"
    assert change.request["ipPermissions"]["items"][0]["fromPort"] == 22
    assert change.to_dict()["request"] == change.request
