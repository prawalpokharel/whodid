import pytest

from helpers import FakeCli, FakeHttp, make_query, utc
from whodid.cli import EXIT_ERROR, EXIT_FOUND, main
from whodid.providers import _http
from whodid.providers.base import WhodidError
from whodid.providers.gcp import (
    ENDPOINT,
    GcpProvider,
    build_filter,
    classify_user_agent,
    merge_operations,
    parse_entry,
    parse_resource,
)

NOW = utc(2026, 12, 1)
PROJECT = "my-project"
VM = "projects/my-project/zones/us-central1-a/instances/my-vm"
OTHER_VM = VM + "-2"
GCLOUD_UA = (
    "google-cloud-sdk gcloud/460.0.0 command/gcloud.compute.instances.stop "
    "invocation-id/abc123 environment/None environment-version/None interactive/True "
    "from-script/False python/3.11.6 term/xterm-256color (Macintosh; Intel Mac OS X 23.2.0),gzip(gfe)"
)
TERRAFORM_UA = (
    "Terraform/1.5.7 (+https://www.terraform.io) Terraform-Plugin-SDK/2.31.0 "
    "terraform-provider-google/5.10.0,gzip(gfe)"
)
BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36,gzip(gfe)"
)
PYTHON_UA = "gl-python/3.11.6 grpc/1.60.0 gax/2.15.0 gapic/1.14.0,gzip(gfe)"
GO_UA = "google-api-go-client/0.5 gke-autoscaler,gzip(gfe)"


def entry(
    insert_id,
    method,
    when,
    principal="alice@example.com",
    user_agent=BROWSER_UA,
    resource_name=VM,
    log="activity",
    status=None,
    operation=None,
):
    """One audit LogEntry, shaped like ``entries.list`` returns it."""
    payload = {
        "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
        "serviceName": "compute.googleapis.com",
        "methodName": method,
        "resourceName": resource_name,
        "requestMetadata": {"callerIp": "203.0.113.10", "callerSuppliedUserAgent": user_agent},
    }
    if principal:
        payload["authenticationInfo"] = {"principalEmail": principal}
    if status is not None:
        payload["status"] = status
    result = {
        "insertId": insert_id,
        "timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.123456789Z"),
        "logName": "projects/my-project/logs/cloudaudit.googleapis.com%2F" + log,
        "resource": {"type": "gce_instance", "labels": {"zone": "us-central1-a", "project_id": PROJECT}},
        "protoPayload": payload,
    }
    if operation is not None:
        result["operation"] = operation
    return result


def gcloud(command):
    assert command[0] == "gcloud"
    if command[1:] == ["auth", "print-access-token"]:
        return "gcp-token\n"
    if command[1:] == ["config", "get-value", "project"]:
        return PROJECT + "\n"
    raise AssertionError("unexpected gcloud command: " + " ".join(command))


def provider(responses, project=None, cli=gcloud, env=None):
    http = FakeHttp(responses)
    cli = FakeCli(cli)
    return GcpProvider(project=project, http=http, cli=cli, env=env or {}), http, cli


# --- pure helpers -----------------------------------------------------------


@pytest.mark.parametrize(
    "resource, expected",
    [
        ("my-vm", (None, "my-vm")),
        ("instances/my-vm", (None, "instances/my-vm")),
        (VM, ("my-project", VM)),
        ("//compute.googleapis.com/" + VM, ("my-project", VM)),
        # "_" and "-" are placeholders, not project ids.
        ("//storage.googleapis.com/projects/_/buckets/my-bucket", (None, "projects/_/buckets/my-bucket")),
        ("projects/-/serviceAccounts/ci@p.iam.gserviceaccount.com", (None, "projects/-/serviceAccounts/ci@p.iam.gserviceaccount.com")),
        ("https://www.googleapis.com/compute/v1/" + VM, ("my-project", VM)),
    ],
)
def test_parse_resource(resource, expected):
    assert parse_resource(resource) == expected


@pytest.mark.parametrize(
    "user_agent, kind, label",
    [
        (GCLOUD_UA, "cli", "gcloud CLI 460.0.0"),
        ("google-cloud-sdk,gzip(gfe)", "cli", "gcloud CLI"),
        (TERRAFORM_UA, "terraform", "Terraform 1.5.7"),
        ("pulumi-gcp/7.0.0 terraform-provider-google/5.0", "pulumi", "Pulumi"),
        (BROWSER_UA, "console", "Console"),
        (PYTHON_UA, "sdk", "SDK (Python)"),
        (GO_UA, "sdk", "SDK (Go)"),
        ("gl-java/17.0.9 gapic/1.40.0", "sdk", "SDK (Java)"),
        ("grpc-go/1.59.0,gzip(gfe)", "sdk", "SDK (Go)"),
        ("grpc-python/1.60.0 grpc-c/37.0.0 (linux; chttp2),gzip(gfe)", "sdk", "SDK (Python)"),
        ("Google-API-Java-Client/2.2.0 Google-HTTP-Java-Client/1.43.3 (gzip),gzip(gfe)", "sdk", "SDK (Java)"),
        ("Terraform/1.5.7 terraform-provider-google-beta/kcc/1.110.0,gzip(gfe)", "config-connector", "Config Connector"),
        ("my-tool/1.0", "unknown", "Unknown (my-tool/1.0)"),
        ("", "unknown", "Unknown"),
        (None, "unknown", "Unknown"),
    ],
)
def test_classify_user_agent(user_agent, kind, label):
    caller = classify_user_agent(user_agent)
    assert (caller.kind, caller.label) == (kind, label)


def test_build_filter_searches_activity_and_system_logs_by_default():
    text = build_filter("my-vm", make_query("my-vm"))

    assert text == (
        '(log_id("cloudaudit.googleapis.com/activity") OR log_id("cloudaudit.googleapis.com/system_event"))'
        ' AND timestamp>="2026-09-02T00:00:00Z" AND timestamp<="2026-12-01T00:00:00Z"'
        ' AND protoPayload.resourceName:"my-vm"'
    )


def test_build_filter_adds_data_access_logs_and_escapes_quotes():
    text = build_filter('odd"name\\x', make_query("x", include_read_only=True))

    assert 'log_id("cloudaudit.googleapis.com/data_access")' in text
    assert text.endswith('protoPayload.resourceName:"odd\\"name\\\\x"')


def test_parse_entry_maps_the_fields():
    change = parse_entry(entry("i1", "v1.compute.instances.stop", utc(2026, 11, 30, 14, 2), user_agent=GCLOUD_UA))

    assert change.provider == "gcp"
    assert change.time == utc(2026, 11, 30, 14, 2).replace(microsecond=123456)
    assert (change.who, change.identity_type) == ("alice@example.com", "user")
    assert change.event_name == "v1.compute.instances.stop"
    assert change.event_source == "compute.googleapis.com"
    assert (change.how, change.how_label) == ("cli", "gcloud CLI 460.0.0")
    assert change.region == "us-central1-a"
    assert change.source_ip == "203.0.113.10"
    assert change.read_only is False
    assert change.error_code is None
    assert change.resources == [{"type": "gce_instance", "name": VM}]


def test_service_accounts_system_events_and_failures_are_recognised():
    robot = parse_entry(
        entry("i1", "v1.compute.instances.insert", utc(2026, 11, 1), principal="ci@my-project.iam.gserviceaccount.com", user_agent=TERRAFORM_UA)
    )
    assert (robot.identity_type, robot.how) == ("service-account", "terraform")

    system = parse_entry(
        entry("i2", "compute.instances.migrateOnHostMaintenance", utc(2026, 11, 2), principal=None, user_agent=None, log="system_event")
    )
    assert (system.who, system.identity_type, system.how_label) == ("Google Cloud", "system", "Google system event")

    denied = parse_entry(
        entry("i3", "v1.compute.instances.delete", utc(2026, 11, 3), status={"code": 7, "message": "Required 'compute.instances.delete' permission"})
    )
    assert denied.error_code == "PERMISSION_DENIED"
    assert "compute.instances.delete" in denied.error_message

    ok = parse_entry(entry("i4", "v1.compute.instances.stop", utc(2026, 11, 4), status={}))
    assert ok.error_code is None

    data = parse_entry(entry("i5", "v1.compute.instances.get", utc(2026, 11, 5), log="data_access"))
    assert data.read_only is True


def test_long_running_operations_are_folded_into_one_change():
    entries = [  # newest first, as the API returns them
        entry("last-ok", "v1.compute.instances.stop", utc(2026, 11, 30, 14, 3), operation={"id": "op-1", "last": True}),
        entry("first-ok", "v1.compute.instances.stop", utc(2026, 11, 30, 14, 2), operation={"id": "op-1", "first": True}),
        entry("last-bad", "v1.compute.instances.insert", utc(2026, 11, 20, 9, 1), operation={"id": "op-2", "last": True}, status={"code": 8, "message": "Quota exceeded"}),
        entry("first-bad", "v1.compute.instances.insert", utc(2026, 11, 20, 9, 0), operation={"id": "op-2", "first": True}),
        entry("whole", "v1.compute.instances.setLabels", utc(2026, 11, 10), operation={"id": "op-3", "first": True, "last": True}),
        entry("orphan", "v1.compute.instances.start", utc(2026, 9, 2, 0, 1), operation={"id": "op-4", "last": True}),
        entry("plain", "v1.compute.instances.setMetadata", utc(2026, 11, 5)),
    ]

    changes = merge_operations(entries)

    assert [c.event_id for c in changes] == ["first-ok", "first-bad", "whole", "plain", "orphan"]
    by_id = {c.event_id: c for c in changes}
    assert by_id["first-ok"].error_code is None
    assert by_id["first-bad"].error_code == "RESOURCE_EXHAUSTED"
    assert by_id["first-bad"].error_message == "Quota exceeded"


# --- the provider -----------------------------------------------------------


def test_search_sends_one_filtered_request_per_page_and_matches_whole_segments():
    google, http, cli = provider(
        [
            {
                "entries": [
                    entry("i3", "v1.compute.instances.stop", utc(2026, 11, 30, 14, 2), user_agent=GCLOUD_UA),
                    entry("x1", "v1.compute.instances.stop", utc(2026, 11, 29), resource_name=OTHER_VM),
                ],
                "nextPageToken": "page-2",
            },
            {
                "entries": [
                    entry("i1", "v1.compute.instances.insert", utc(2026, 9, 3, 17, 20), principal="ci@my-project.iam.gserviceaccount.com", user_agent=TERRAFORM_UA),
                ]
            },
        ]
    )

    outcome = google.search(make_query("my-vm"))

    assert [c.event_id for c in outcome.result.changes] == ["i3", "i1"]
    assert outcome.scope == "project my-project"
    first, second = http.calls
    assert (first["method"], first["url"], first["token"]) == ("POST", ENDPOINT, "gcp-token")
    assert first["body"] == {
        "resourceNames": ["projects/my-project"],
        "filter": build_filter("my-vm", make_query("my-vm")),
        "orderBy": "timestamp desc",
        "pageSize": 1000,
    }
    assert second["body"]["pageToken"] == "page-2"
    assert second["body"]["filter"] == first["body"]["filter"]
    assert cli.commands == [["gcloud", "config", "get-value", "project"], ["gcloud", "auth", "print-access-token"]]


def test_the_project_comes_from_a_full_resource_name():
    google, http, cli = provider([{"entries": [entry("i1", "v1.compute.instances.stop", utc(2026, 11, 30))]}])

    outcome = google.search(make_query("//compute.googleapis.com/" + VM))

    assert len(outcome.result.changes) == 1
    assert http.calls[0]["body"]["resourceNames"] == ["projects/my-project"]
    assert 'protoPayload.resourceName:"' + VM + '"' in http.calls[0]["body"]["filter"]
    assert cli.commands == [["gcloud", "auth", "print-access-token"]]


def test_project_flag_and_environment_take_precedence_over_gcloud_config():
    google, http, cli = provider([{}], project="flag-project")
    google.search(make_query("my-vm"))
    assert http.calls[0]["body"]["resourceNames"] == ["projects/flag-project"]

    env = {"GOOGLE_CLOUD_PROJECT": "env-project", "WHODID_GCP_TOKEN": "env-token"}
    google, http, cli = provider([{}], env=env)
    google.search(make_query("my-vm"))
    assert http.calls[0]["body"]["resourceNames"] == ["projects/env-project"]
    assert http.calls[0]["token"] == "env-token"
    assert cli.commands == []


def test_limit_stops_reading_older_pages():
    google, http, _ = provider(
        [
            {
                "entries": [
                    entry("i3", "v1.compute.instances.stop", utc(2026, 11, 30)),
                    entry("i2", "v1.compute.instances.start", utc(2026, 11, 29)),
                ],
                "nextPageToken": "page-2",
            }
            # No second page is queued: asking for it would raise.
        ]
    )

    result = google.search(make_query("my-vm", limit=1)).result

    assert [c.event_id for c in result.changes] == ["i3"]
    assert len(http.calls) == 1


def test_failed_calls_are_hidden_unless_asked_for():
    page = {
        "entries": [
            entry("f1", "v1.compute.instances.delete", utc(2026, 11, 30), principal="mallory@example.com", status={"code": 7, "message": "denied"}),
            entry("i1", "v1.compute.instances.stop", utc(2026, 11, 1)),
        ]
    }

    google, _, _ = provider([page])
    hidden = google.search(make_query("my-vm")).result
    assert [c.event_id for c in hidden.changes] == ["i1"]
    assert hidden.hidden_failed == 1

    google, _, _ = provider([page])
    shown = google.search(make_query("my-vm", include_failed=True)).result
    assert [c.event_id for c in shown.changes] == ["f1", "i1"]


def test_data_access_logs_are_requested_only_with_include_read_only():
    page = {"entries": [entry("r1", "v1.compute.instances.get", utc(2026, 11, 30), log="data_access")]}

    google, http, _ = provider([page])
    result = google.search(make_query("my-vm", include_read_only=True)).result

    assert "data_access" in http.calls[0]["body"]["filter"]
    assert [c.event_id for c in result.changes] == ["r1"]

    google, http, _ = provider([{}])
    google.search(make_query("my-vm"))
    assert "data_access" not in http.calls[0]["body"]["filter"]


@pytest.mark.parametrize(
    "error, fragment",
    [
        (_http.HttpError(401, "invalid credentials"), "Run `gcloud auth login`"),
        (_http.HttpError(403, "Permission denied"), "logging.logEntries.list"),
        (_http.HttpError(404, "not found"), "Project my-project was not found"),
        (_http.HttpError(429, ""), "throttling"),
        (_http.HttpError(500, "boom"), "HTTP 500"),
        (_http.NetworkError("no route"), "Could not reach the Cloud Logging API"),
    ],
)
def test_api_errors_are_explained(error, fragment):
    google, _, _ = provider([error])

    with pytest.raises(WhodidError) as caught:
        google.search(make_query("my-vm"))

    assert fragment in str(caught.value)


@pytest.mark.parametrize(
    "cli_result, env, fragment",
    [
        (_http.CliNotFound("gcloud"), {}, "needs the gcloud CLI"),
        (_http.CliFailed("You do not currently have an active account selected."), {}, "Run `gcloud auth login`"),
        ("(unset)\n", {}, "No Google Cloud project given"),
        ("\n", {}, "No Google Cloud project given"),
        (None, {"WHODID_GCP_TOKEN": "t"}, "No Google Cloud project given"),
    ],
)
def test_credential_and_project_problems_are_explained(cli_result, env, fragment):
    google, http, _ = provider([], cli=lambda command: cli_result, env=env)

    with pytest.raises(WhodidError) as caught:
        google.search(make_query("my-vm"))

    assert fragment in str(caught.value)
    assert http.calls == []


def test_an_empty_token_from_gcloud_is_reported():
    def no_token(command):
        return PROJECT if command[1] == "config" else ""

    google, http, _ = provider([], cli=no_token)

    with pytest.raises(WhodidError, match="returned no access token"):
        google.search(make_query("my-vm"))


# --- through the command line ------------------------------------------------


def gcp_factories(responses):
    http = FakeHttp(responses)
    cli = FakeCli(gcloud)

    def build(args):
        return GcpProvider(project=args.project, http=http, cli=cli, env={})

    return {"gcp": build}


def test_cli_prints_a_google_cloud_table(capsys):
    factories = gcp_factories(
        [
            {
                "entries": [
                    entry("i3", "v1.compute.instances.stop", utc(2026, 11, 30, 14, 2), user_agent=GCLOUD_UA),
                    entry("i1", "v1.compute.instances.insert", utc(2026, 9, 3, 17, 20), principal="ci@my-project.iam.gserviceaccount.com", user_agent=TERRAFORM_UA),
                ]
            }
        ]
    )

    code = main(["--provider", "gcp", "my-vm", "--project", "my-project"], factories=factories, now=NOW, env={})
    out = capsys.readouterr().out

    assert code == EXIT_FOUND
    lines = out.splitlines()
    assert lines[0] == "my-vm - Google Cloud project my-project - last 90 days - 2 events"
    assert lines[1] == "Matched by name: zones/us-central1-a/instances/my-vm"
    assert lines[4].split() == ["2026-11-30", "14:02", "alice@example.com", "v1.compute.instances.stop", "gcloud", "CLI", "460.0.0"]
    assert lines[5].split() == [
        "2026-09-03", "17:20", "ci@my-project.iam.gserviceaccount.com", "v1.compute.instances.insert", "Terraform", "1.5.7",
    ]


def test_cli_allows_400_days_on_google_cloud(capsys):
    factories = gcp_factories([{"entries": [entry("i1", "v1.compute.instances.stop", utc(2026, 1, 15))]}])

    code = main([VM, "--days", "400"], factories=factories, now=NOW, env={})

    assert code == EXIT_FOUND
    assert "last 400 days" in capsys.readouterr().out


def test_cli_reports_google_errors_without_a_traceback(capsys):
    factories = gcp_factories([_http.HttpError(403, "Permission 'logging.logEntries.list' denied")])

    code = main(["--provider", "gcp", "my-vm"], factories=factories, now=NOW, env={})
    captured = capsys.readouterr()

    assert code == EXIT_ERROR
    assert captured.out == ""
    assert "Access denied" in captured.err
    assert "Traceback" not in captured.err


# --- regressions found in pre-publication review -----------------------------


def test_resource_names_leave_out_containers():
    from whodid.providers.gcp import resource_names

    assert resource_names(VM) == ["my-vm"]
    assert resource_names(VM + "/disks/d1") == ["my-vm", "d1"]
    assert resource_names("projects/shop/global/firewalls/allow-ssh") == ["allow-ssh"]
    assert resource_names("projects/_/buckets/my-bucket") == ["my-bucket"]
    assert resource_names("projects/shop") == ["shop"]  # the project itself
    assert resource_names("projects/shop/locations/us/keyRings/ring") == ["ring"]


@pytest.mark.parametrize(
    "resource_name, wanted, expected",
    [
        ("projects/shop/zones/us-central1-a/instances/shop", "shop", True),
        ("projects/shop", "shop", True),  # the project's own changes
        ("projects/shop/zones/us-central1-a/instances/payroll", "shop", False),  # merely in project shop
        ("projects/shop/global/firewalls/allow-ssh", "shop", False),
        (VM, "us-central1-a", False),  # a zone is not a resource name
        (VM, "instances", False),  # nor is a collection
        (OTHER_VM, "my-vm", False),
        (VM, "instances/my-vm", True),
        (VM, VM, True),
    ],
)
def test_a_bare_name_does_not_match_its_containers(resource_name, wanted, expected):
    from whodid.providers.gcp import resource_matches

    assert resource_matches(resource_name, wanted) is expected


def test_a_name_shared_with_the_project_does_not_pull_in_the_whole_project():
    google, _, _ = provider(
        [
            {
                "entries": [
                    entry("fw", "v1.compute.firewalls.delete", utc(2026, 11, 30), resource_name="projects/shop/global/firewalls/allow-ssh"),
                    entry("vm", "v1.compute.instances.stop", utc(2026, 11, 29), resource_name="projects/shop/zones/us-central1-a/instances/shop"),
                ]
            }
        ],
        project="shop",
    )

    changes = google.search(make_query("shop")).result.changes

    assert [c.event_id for c in changes] == ["vm"]
    assert changes[0].target == "zones/us-central1-a/instances/shop"


def test_real_system_events_carry_a_system_principal_and_are_still_system_events():
    preempted = parse_entry(
        entry("s1", "compute.instances.preempted", utc(2026, 11, 2), principal="system@google.com", user_agent=None, log="system_event")
    )
    assert (preempted.who, preempted.identity_type, preempted.how_label) == (
        "Google Cloud",
        "system",
        "Google system event",
    )


def test_impersonation_names_the_person_behind_the_service_account():
    impersonated = entry("i1", "v1.compute.instances.delete", utc(2026, 11, 30), principal="deployer@my-project.iam.gserviceaccount.com")
    impersonated["protoPayload"]["authenticationInfo"]["serviceAccountDelegationInfo"] = [
        {"firstPartyPrincipal": {"principalEmail": "alice@example.com"}}
    ]

    change = parse_entry(impersonated)

    assert change.who == "deployer@my-project.iam.gserviceaccount.com (via alice@example.com)"
    assert change.identity_type == "service-account"


@pytest.mark.parametrize(
    "method, permission, expected",
    [
        ("storage.objects.delete", "DATA_WRITE", False),  # a write in the Data Access log
        ("storage.objects.get", "DATA_READ", True),
        ("storage.buckets.getIamPolicy", "ADMIN_READ", True),
        ("storage.objects.delete", None, False),  # no permission type: fall back to the verb
        ("storage.objects.list", None, True),
    ],
)
def test_data_access_writes_are_not_called_read_only(method, permission, expected):
    logged = entry("d1", method, utc(2026, 11, 30), log="data_access")
    if permission:
        logged["protoPayload"]["authorizationInfo"] = [{"permission": "x", "granted": True, "permissionType": permission}]

    assert parse_entry(logged).read_only is expected


def test_an_operation_split_across_a_page_boundary_is_not_counted_early():
    """The closing record ends page 1; its opening record is on page 2."""
    google, http, _ = provider(
        [
            {
                "entries": [
                    entry("last", "v1.compute.instances.stop", utc(2026, 11, 30, 14, 3), user_agent=None, operation={"id": "op-1", "last": True}),
                ],
                "nextPageToken": "page-2",
            },
            {
                "entries": [
                    entry("first", "v1.compute.instances.stop", utc(2026, 11, 30, 14, 2), user_agent=GCLOUD_UA, operation={"id": "op-1", "first": True}),
                ]
            },
        ]
    )

    changes = google.search(make_query("my-vm", limit=1)).result.changes

    assert len(http.calls) == 2
    assert [c.event_id for c in changes] == ["first"]
    assert changes[0].how_label == "gcloud CLI 460.0.0"


def test_a_self_link_is_understood():
    google, http, cli = provider([{"entries": [entry("i1", "v1.compute.instances.stop", utc(2026, 11, 30))]}])

    outcome = google.search(make_query("https://www.googleapis.com/compute/v1/" + VM))

    assert len(outcome.result.changes) == 1
    assert http.calls[0]["body"]["resourceNames"] == ["projects/my-project"]


def test_a_placeholder_project_falls_back_to_the_configured_one():
    google, http, _ = provider([{"entries": []}])

    google.search(make_query("//storage.googleapis.com/projects/_/buckets/my-bucket"))

    assert http.calls[0]["body"]["resourceNames"] == ["projects/my-project"]


def test_the_no_project_advice_fits_how_the_token_was_supplied():
    google, _, _ = provider([], env={"WHODID_GCP_TOKEN": "t"})

    with pytest.raises(WhodidError) as caught:
        google.search(make_query("my-vm"))

    assert "GOOGLE_CLOUD_PROJECT" in str(caught.value)
    assert "gcloud config" not in str(caught.value)


def test_the_request_is_kept_when_google_logs_one():
    logged = entry("i1", "v1.compute.firewalls.patch", utc(2026, 11, 30))
    logged["protoPayload"]["request"] = {"alloweds": [{"IPProtocol": "tcp", "ports": ["22"]}]}

    assert parse_entry(logged).request["alloweds"][0]["ports"] == ["22"]
