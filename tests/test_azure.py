import json
from urllib.parse import unquote

import pytest

from helpers import FakeCli, FakeHttp, make_query, utc
from whodid.cli import EXIT_ERROR, EXIT_FOUND, main
from whodid.providers import _http
from whodid.providers.azure import (
    AzureProvider,
    collapse_operations,
    describe_caller,
    parse_record,
    parse_resource,
    resource_matches,
)
from whodid.providers.base import WhodidError

NOW = utc(2026, 12, 1)
SUB = "11111111-2222-3333-4444-555555555555"
PORTAL = "c44b4083-3bb0-49c1-b47d-974e53cbdf3c"
AZ_CLI = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
POWERSHELL = "1950a258-227b-4e31-a9cf-717495945fc2"
PIPELINE_APP = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
PIPELINE_OBJECT = "99999999-8888-7777-6666-555555555555"
NSG_ID = (
    "/subscriptions/" + SUB + "/resourceGroups/rg-prod/providers/"
    "Microsoft.Network/networkSecurityGroups/web-nsg"
)
RULE_ID = NSG_ID + "/securityRules/allow-ssh"
OTHER_NSG_ID = NSG_ID + "-2"
NSG_WRITE = "Microsoft.Network/networkSecurityGroups/write"
RULE_WRITE = "Microsoft.Network/networkSecurityGroups/securityRules/write"


def record(
    event_id,
    operation,
    when,
    status="Succeeded",
    caller="alice@example.com",
    app_id=PORTAL,
    resource_id=NSG_ID,
    operation_id=None,
    category="Administrative",
    claims=None,
    sub_status="",
):
    """One Activity Log record, shaped like the REST API returns it."""
    return {
        "eventDataId": event_id,
        "operationId": operation_id or event_id,
        "eventTimestamp": when.strftime("%Y-%m-%dT%H:%M:%S.1234567Z"),
        "operationName": {"value": operation, "localizedValue": "Create or Update"},
        "status": {"value": status, "localizedValue": status},
        "subStatus": {"value": sub_status, "localizedValue": sub_status},
        "category": {"value": category, "localizedValue": category},
        "caller": caller,
        "claims": {"appid": app_id} if claims is None else claims,
        "resourceId": resource_id,
        "resourceGroupName": "rg-prod",
        "resourceProviderName": {"value": "Microsoft.Network"},
        "resourceType": {"value": "Microsoft.Network/networkSecurityGroups"},
        "httpRequest": {"clientIpAddress": "203.0.113.10", "method": "PUT"},
        "properties": {"statusMessage": '{"error":{"code":"AuthorizationFailed"}}'},
    }


def az_login(command):
    assert command[:3] == ["az", "account", "get-access-token"]
    return json.dumps({"accessToken": "az-token", "subscription": SUB, "tenant": "t"})


def provider(responses, subscription=None, cli=az_login, env=None):
    http = FakeHttp(responses)
    cli = FakeCli(cli)
    return AzureProvider(subscription=subscription, http=http, cli=cli, env=env or {}), http, cli


# --- pure helpers -----------------------------------------------------------


def test_parse_resource_reads_the_subscription_and_group():
    assert parse_resource(NSG_ID) == (SUB, "rg-prod")
    assert parse_resource("/subscriptions/" + SUB) == (SUB, None)
    assert parse_resource("web-nsg") == (None, None)


@pytest.mark.parametrize(
    "resource_id, wanted, expected",
    [
        (NSG_ID, NSG_ID, True),
        (NSG_ID.upper(), NSG_ID, True),  # Azure resource ids are case-insensitive
        (RULE_ID, NSG_ID, True),  # a rule inside the group is a change to the group
        (OTHER_NSG_ID, NSG_ID, False),  # web-nsg-2 is a different resource
        (NSG_ID, "web-nsg", True),
        (RULE_ID, "web-nsg", True),
        (OTHER_NSG_ID, "web-nsg", False),
        (NSG_ID, "WEB-NSG", True),
        (NSG_ID, "web", False),
    ],
)
def test_resource_matches(resource_id, wanted, expected):
    assert resource_matches(resource_id, wanted) is expected


@pytest.mark.parametrize(
    "caller, claims, who, identity_type, how_kind, how_label",
    [
        ("alice@example.com", {"appid": PORTAL}, "alice@example.com", "user", "console", "Portal"),
        ("alice@example.com", {"appid": AZ_CLI}, "alice@example.com", "user", "cli", "Azure CLI"),
        ("alice@example.com", {"appid": POWERSHELL.upper()}, "alice@example.com", "user", "powershell", "Azure PowerShell"),
        ("alice@example.com", {"appid": PIPELINE_APP}, "alice@example.com", "user", "unknown", "App " + PIPELINE_APP),
        ("alice@example.com", {}, "alice@example.com", "user", "unknown", "Unknown"),
        (PIPELINE_OBJECT, {"appid": PIPELINE_APP}, "app " + PIPELINE_APP, "service-principal", "service-principal", "Service principal"),
        (PIPELINE_OBJECT, {}, "principal " + PIPELINE_OBJECT, "service-principal", "service-principal", "Service principal"),
        (
            PIPELINE_OBJECT,
            {"appid": PIPELINE_APP, "xms_mirid": "/subscriptions/s/resourcegroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/deployer"},
            "managed identity deployer",
            "managed-identity",
            "managed-identity",
            "Managed identity",
        ),
        ("Microsoft.RecoveryServices", {}, "Microsoft.RecoveryServices", "unknown", "unknown", "Unknown"),
        ("", {}, "unknown", "unknown", "unknown", "Unknown"),
    ],
)
def test_describe_caller(caller, claims, who, identity_type, how_kind, how_label):
    got_who, got_type, how = describe_caller({"caller": caller, "claims": claims})
    assert (got_who, got_type, how.kind, how.label) == (who, identity_type, how_kind, how_label)


def test_parse_record_maps_the_fields():
    change = parse_record(record("e1", RULE_WRITE, utc(2026, 11, 30, 14, 2), resource_id=RULE_ID))

    assert change.provider == "azure"
    assert change.time == utc(2026, 11, 30, 14, 2).replace(microsecond=123456)
    assert change.who == "alice@example.com"
    assert change.event_name == RULE_WRITE
    assert change.event_source == "Microsoft.Network"
    assert (change.how, change.how_label) == ("console", "Portal")
    assert change.source_ip == "203.0.113.10"
    assert change.read_only is False
    assert change.error_code is None
    assert change.resources == [{"type": "Microsoft.Network/networkSecurityGroups", "name": RULE_ID}]


def test_a_failed_record_carries_its_error():
    change = parse_record(
        record("e1", NSG_WRITE, utc(2026, 11, 30), status="Failed", sub_status="Forbidden")
    )
    assert change.error_code == "Forbidden"
    assert "AuthorizationFailed" in change.error_message

    bare = parse_record(record("e2", NSG_WRITE, utc(2026, 11, 30), status="Failed"))
    assert bare.error_code == "Failed"


def test_collapse_keeps_the_final_record_of_each_operation():
    records = [
        record("e3", NSG_WRITE, utc(2026, 11, 30, 14, 2, ), status="Succeeded", operation_id="op-1"),
        record("e2", NSG_WRITE, utc(2026, 11, 30, 14, 1), status="Accepted", operation_id="op-1"),
        record("e1", NSG_WRITE, utc(2026, 11, 30, 14, 0), status="Started", operation_id="op-1"),
        record("f2", NSG_WRITE, utc(2026, 11, 29, 9, 1), status="Failed", operation_id="op-2"),
        record("f1", NSG_WRITE, utc(2026, 11, 29, 9, 0), status="Started", operation_id="op-2"),
        record("a1", NSG_WRITE, utc(2026, 11, 28, 8, 0), status="Accepted", operation_id="op-3"),
    ]

    kept = sorted(r["eventDataId"] for r in collapse_operations(records))

    assert kept == ["a1", "e3", "f2"]


# --- the provider -----------------------------------------------------------


def test_search_by_name_filters_client_side_and_follows_pages():
    page_two = "https://management.azure.com/subscriptions/" + SUB + "/next?skiptoken=abc"
    azure, http, cli = provider(
        [
            {
                "value": [
                    record("e3", RULE_WRITE, utc(2026, 11, 30, 14, 2), resource_id=RULE_ID),
                    record("x1", NSG_WRITE, utc(2026, 11, 29), resource_id=OTHER_NSG_ID),
                ],
                "nextLink": page_two,
            },
            {
                "value": [
                    record("e1", NSG_WRITE, utc(2026, 9, 3, 17, 20), caller=PIPELINE_OBJECT, app_id=PIPELINE_APP),
                    record("h1", "Microsoft.Resourcehealth/healthevent/Updated/action", utc(2026, 9, 1), category="ResourceHealth"),
                ]
            },
        ]
    )

    outcome = azure.search(make_query("web-nsg"))

    assert [c.event_id for c in outcome.result.changes] == ["e3", "e1"]
    assert [c.how for c in outcome.result.changes] == ["console", "service-principal"]
    assert outcome.scope == "subscription " + SUB
    assert outcome.show_region is False

    first = http.calls[0]
    assert first["method"] == "GET" and first["token"] == "az-token"
    assert first["url"].startswith(
        "https://management.azure.com/subscriptions/" + SUB
        + "/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter="
    )
    assert unquote(first["url"].split("$filter=")[1]) == (
        # Five minutes inside the 90-day retention edge, not exactly on it.
        "eventTimestamp ge '2026-09-02T00:05:00Z' and eventTimestamp le '2026-12-01T00:00:00Z'"
    )
    assert http.calls[1]["url"] == page_two
    assert cli.commands == [
        ["az", "account", "get-access-token", "--resource", "https://management.azure.com/", "--output", "json"]
    ]


def test_a_full_resource_id_narrows_the_query_to_its_resource_group():
    azure, http, cli = provider(
        [
            {
                "value": [
                    record("e2", RULE_WRITE, utc(2026, 11, 30), resource_id=RULE_ID.upper()),
                    record("e1", NSG_WRITE, utc(2026, 11, 1)),
                    record("x1", NSG_WRITE, utc(2026, 11, 2), resource_id=OTHER_NSG_ID),
                ]
            }
        ]
    )

    outcome = azure.search(make_query(NSG_ID))

    assert [c.event_id for c in outcome.result.changes] == ["e2", "e1"]
    assert outcome.scope == "subscription " + SUB + ", resource group rg-prod"
    assert unquote(http.calls[0]["url"]).endswith("and resourceGroupName eq 'rg-prod'")
    # The subscription in the id is the one the token is requested for.
    assert cli.commands[0][-2:] == ["--subscription", SUB]


def test_the_token_is_never_sent_to_another_host():
    azure, http, _ = provider(
        [{"value": [record("e1", NSG_WRITE, utc(2026, 11, 1))], "nextLink": "https://evil.example/steal"}]
    )

    outcome = azure.search(make_query("web-nsg"))

    assert len(http.calls) == 1
    assert len(outcome.result.changes) == 1


def test_failed_operations_are_hidden_unless_asked_for():
    page = {
        "value": [
            record("f1", NSG_WRITE, utc(2026, 11, 30), status="Failed", sub_status="Forbidden", caller="mallory@example.com"),
            record("e1", NSG_WRITE, utc(2026, 11, 1)),
        ]
    }

    azure, _, _ = provider([page])
    hidden = azure.search(make_query("web-nsg")).result
    assert [c.event_id for c in hidden.changes] == ["e1"]
    assert hidden.hidden_failed == 1

    azure, _, _ = provider([page])
    shown = azure.search(make_query("web-nsg", include_failed=True)).result
    assert [c.event_id for c in shown.changes] == ["f1", "e1"]
    assert shown.changes[0].error_code == "Forbidden"


def test_limit_keeps_the_newest_changes():
    azure, _, _ = provider(
        [{"value": [record("e%d" % day, NSG_WRITE, utc(2026, 11, day)) for day in (5, 20, 10)]}]
    )

    result = azure.search(make_query("web-nsg", limit=2)).result

    assert [c.event_id for c in result.changes] == ["e20", "e10"]


def test_a_token_from_the_environment_skips_the_cli():
    env = {"WHODID_AZURE_TOKEN": "env-token", "AZURE_SUBSCRIPTION_ID": SUB}
    azure, http, cli = provider([{"value": []}], env=env)

    azure.search(make_query("web-nsg"))

    assert cli.commands == []
    assert http.calls[0]["token"] == "env-token"


@pytest.mark.parametrize(
    "error, fragment",
    [
        (_http.HttpError(401, "token expired"), "Run `az login`"),
        (_http.HttpError(403, "does not have authorization"), "Microsoft.Insights/eventtypes/values/read"),
        (_http.HttpError(404, "SubscriptionNotFound"), "was not found"),
        (_http.HttpError(429, ""), "throttling"),
        (_http.HttpError(500, "boom"), "HTTP 500"),
        (_http.NetworkError("no route"), "Could not reach Azure Resource Manager"),
    ],
)
def test_api_errors_are_explained(error, fragment):
    azure, _, _ = provider([error])

    with pytest.raises(WhodidError) as caught:
        azure.search(make_query("web-nsg"))

    assert fragment in str(caught.value)


@pytest.mark.parametrize(
    "cli_result, env, fragment",
    [
        (_http.CliNotFound("az"), {}, "needs the Azure CLI"),
        (_http.CliFailed("Please run 'az login' to setup account."), {}, "Run `az login`"),
        ("not json", {}, "Could not read the access token"),
        (json.dumps({"accessToken": "", "subscription": SUB}), {}, "returned no access token"),
        (json.dumps({"accessToken": "t", "subscription": ""}), {}, "No Azure subscription selected"),
        (None, {"WHODID_AZURE_TOKEN": "t"}, "No Azure subscription given"),
    ],
)
def test_credential_problems_are_explained(cli_result, env, fragment):
    azure, http, _ = provider([], cli=lambda command: cli_result, env=env)

    with pytest.raises(WhodidError) as caught:
        azure.search(make_query("web-nsg"))

    assert fragment in str(caught.value)
    assert http.calls == []


def test_a_conflicting_subscription_flag_is_rejected():
    other = "aaaaaaaa-0000-0000-0000-000000000000"
    azure, http, cli = provider([], subscription=other)

    with pytest.raises(WhodidError, match="does not match the subscription in the resource id"):
        azure.search(make_query(NSG_ID))

    assert http.calls == [] and cli.commands == []


# --- through the command line ------------------------------------------------


def azure_factories(responses):
    http = FakeHttp(responses)
    cli = FakeCli(az_login)

    def build(args):
        return AzureProvider(subscription=args.subscription, http=http, cli=cli, env={})

    return {"azure": build}


def test_cli_detects_azure_from_a_resource_id(capsys):
    factories = azure_factories(
        [
            {
                "value": [
                    record("e2", RULE_WRITE, utc(2026, 11, 30, 14, 2), resource_id=RULE_ID),
                    record("e1", NSG_WRITE, utc(2026, 9, 3, 17, 20), caller=PIPELINE_OBJECT, app_id=PIPELINE_APP),
                ]
            }
        ]
    )

    code = main([NSG_ID], factories=factories, now=NOW, env={})
    out = capsys.readouterr().out

    assert code == EXIT_FOUND
    lines = out.splitlines()
    assert lines[0] == NSG_ID + " - Azure subscription " + SUB + ", resource group rg-prod - last 90 days - 2 events"
    # The group and one of its rules both matched, so the table says which is which.
    assert lines[2].split() == ["WHEN", "(UTC)", "WHO", "EVENT", "RESOURCE", "HOW"]
    assert lines[3].split() == [
        "2026-11-30", "14:02", "alice@example.com", RULE_WRITE,
        "rg-prod/networkSecurityGroups/web-nsg/securityRules/allow-ssh", "Portal",
    ]
    assert lines[4].split() == [
        "2026-09-03", "17:20", "app", PIPELINE_APP, NSG_WRITE,
        "rg-prod/networkSecurityGroups/web-nsg", "Service", "principal",
    ]


def test_cli_reports_azure_errors_without_a_traceback(capsys):
    factories = azure_factories([_http.HttpError(403, "The client does not have authorization")])

    code = main(["--provider", "azure", "web-nsg"], factories=factories, now=NOW, env={})
    captured = capsys.readouterr()

    assert code == EXIT_ERROR
    assert captured.out == ""
    assert "Access denied" in captured.err
    assert "Traceback" not in captured.err


# --- regressions found in pre-publication review -----------------------------

SHOP_GROUP = "/subscriptions/" + SUB + "/resourceGroups/shop"
SHOP_APP = SHOP_GROUP + "/providers/Microsoft.Web/sites/shop"
SHOP_SQL = SHOP_GROUP + "/providers/Microsoft.Sql/servers/payroll-db"
SHOP_VAULT = SHOP_GROUP + "/providers/Microsoft.KeyVault/vaults/secrets-kv"
VM_ROLE = (
    "/subscriptions/" + SUB + "/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/web"
    "/providers/Microsoft.Authorization/roleAssignments/0000-1111"
)


def test_resource_names_leave_out_containers():
    from whodid.providers.azure import resource_names

    assert resource_names(RULE_ID) == ["web-nsg", "allow-ssh"]
    assert resource_names(SHOP_SQL) == ["payroll-db"]
    assert resource_names(SHOP_GROUP) == ["shop"]
    assert resource_names(VM_ROLE) == ["web", "0000-1111"]
    assert resource_names("/subscriptions/" + SUB) == []


@pytest.mark.parametrize(
    "resource_id, wanted, expected",
    [
        (SHOP_APP, "shop", True),
        (SHOP_GROUP, "shop", True),  # the group's own changes
        (SHOP_SQL, "shop", False),  # merely inside a group called shop
        (SHOP_VAULT, "shop", False),
        (SHOP_SQL, SUB, False),  # the subscription id is not a resource name
        (SHOP_SQL, "servers", False),  # nor is a type
        (SHOP_SQL, "servers/payroll-db", True),
        (VM_ROLE, "web", True),
    ],
)
def test_a_bare_name_does_not_match_its_containers(resource_id, wanted, expected):
    assert resource_matches(resource_id, wanted) is expected


def test_a_name_shared_with_a_resource_group_does_not_pull_in_the_whole_group():
    azure, _, _ = provider(
        [
            {
                "value": [
                    record("sql", "Microsoft.Sql/servers/delete", utc(2026, 11, 30), resource_id=SHOP_SQL),
                    record("kv", "Microsoft.KeyVault/vaults/write", utc(2026, 11, 29), resource_id=SHOP_VAULT),
                    record("app", "Microsoft.Web/sites/write", utc(2026, 11, 28), resource_id=SHOP_APP),
                ]
            }
        ]
    )

    changes = azure.search(make_query("shop")).result.changes

    assert [c.event_id for c in changes] == ["app"]
    assert changes[0].target == "shop/sites/shop"


@pytest.mark.parametrize(
    "link",
    [
        "https://Management.Azure.com/subscriptions/x/next?$skiptoken=abc",
        "https://management.azure.com:443/subscriptions/x/next?$skiptoken=abc",
    ],
)
def test_next_links_to_the_same_host_are_followed_whatever_their_spelling(link):
    azure, http, _ = provider([{"value": [], "nextLink": link}, {"value": []}])

    outcome = azure.search(make_query("web-nsg"))

    assert [call["url"] for call in http.calls][1] == link
    assert outcome.warnings == []


@pytest.mark.parametrize(
    "link",
    [
        "https://evil.example/steal",
        "http://management.azure.com/subscriptions/x/next",
        "https://management.azure.com.evil.example/next",
        "/subscriptions/x/next?$skiptoken=abc",
        "https://evil.example\\@management.azure.com/next",
        "https://user@management.azure.com/next",
    ],
)
def test_an_untrusted_next_link_is_not_followed_and_the_user_is_told(link):
    azure, http, _ = provider([{"value": [record("e1", NSG_WRITE, utc(2026, 11, 1))], "nextLink": link}])

    outcome = azure.search(make_query("web-nsg"))

    assert len(http.calls) == 1
    assert any("some events were not read" in warning for warning in outcome.warnings)


def test_a_subscription_given_by_name_is_replaced_by_the_id_az_returns():
    azure, http, cli = provider([{"value": []}], subscription="Production")

    outcome = azure.search(make_query("web-nsg"))

    assert cli.commands[0][-2:] == ["--subscription", "Production"]
    assert "/subscriptions/" + SUB + "/providers/" in http.calls[0]["url"]
    assert outcome.scope == "subscription " + SUB


@pytest.mark.parametrize("output", ["[]", '"token"', "null", "42"])
def test_unexpected_az_output_is_reported_not_crashed_on(output):
    azure, http, _ = provider([], cli=lambda command: output)

    with pytest.raises(WhodidError, match="Could not read the access token"):
        azure.search(make_query("web-nsg"))


def test_include_read_only_is_called_out_as_having_no_effect():
    azure, _, _ = provider([{"value": []}])

    outcome = azure.search(make_query("web-nsg", include_read_only=True))

    assert any("--include-read-only has no effect" in warning for warning in outcome.warnings)


def test_the_request_body_is_kept_when_azure_logs_one():
    logged = record("e1", RULE_WRITE, utc(2026, 11, 30), resource_id=RULE_ID)
    logged["properties"]["requestbody"] = '{"properties": {"destinationPortRange": "22", "access": "Allow"}}'

    change = parse_record(logged)

    assert change.request["properties"]["destinationPortRange"] == "22"
    assert parse_record(record("e2", NSG_WRITE, utc(2026, 11, 1))).request is None
