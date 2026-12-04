import pytest

from helpers import utc
from whodid.cli import EXIT_ERROR, EXIT_NOTHING, main
from whodid.model import LookupResult
from whodid.providers import detect_provider
from whodid.providers.aws import AwsProvider
from whodid.providers.base import Provider, SearchOutcome

NOW = utc(2026, 12, 1)


@pytest.mark.parametrize(
    "resource, expected",
    [
        ("arn:aws:s3:::my-bucket", "aws"),
        ("sg-0abc1234def567890", "aws"),
        ("i-0123456789abcdef0", "aws"),
        ("vpc-0abc1234", "aws"),
        (
            "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg/providers/"
            "Microsoft.Network/networkSecurityGroups/my-nsg",
            "azure",
        ),
        ("/SUBSCRIPTIONS/11111111-2222-3333-4444-555555555555", "azure"),
        ("//compute.googleapis.com/projects/p/zones/z/instances/my-vm", "gcp"),
        ("projects/p/zones/z/instances/my-vm", "gcp"),
        ("https://www.googleapis.com/compute/v1/projects/p/zones/z/instances/my-vm", "gcp"),
        ("ARN:aws:s3:::my-bucket", "aws"),
        ("my-bucket", None),
        ("my-vm", None),
        ("sg-not-an-id", None),
    ],
)
def test_detect_provider(resource, expected):
    assert detect_provider(resource) == expected


class RecordingProvider(Provider):
    """A provider that finds nothing and remembers that it was asked."""

    max_days = 90

    def __init__(self, name, label):
        self.name = name
        self.label = label
        self.queries = []

    def search(self, query):
        self.queries.append(query)
        return SearchOutcome(LookupResult(), "somewhere", hints=["a provider hint"])


def recording_factories():
    providers = {
        "aws": RecordingProvider("aws", "AWS"),
        "azure": RecordingProvider("azure", "Azure"),
        "gcp": RecordingProvider("gcp", "Google Cloud"),
    }
    factories = {name: (lambda args, p=provider: p) for name, provider in providers.items()}
    return providers, factories


def searched(providers):
    return sorted(name for name, provider in providers.items() if provider.queries)


@pytest.mark.parametrize(
    "argv, env, expected",
    [
        (["my-thing"], {}, "aws"),  # a plain name defaults to AWS
        (["my-thing"], {"WHODID_PROVIDER": "gcp"}, "gcp"),
        (["my-thing", "--provider", "azure"], {"WHODID_PROVIDER": "gcp"}, "azure"),
        (["arn:aws:s3:::my-bucket"], {"WHODID_PROVIDER": "gcp"}, "aws"),  # the id wins over the env
        (["projects/p/zones/z/instances/vm"], {}, "gcp"),
        (["/subscriptions/1111/resourceGroups/rg"], {}, "azure"),
    ],
)
def test_the_right_cloud_is_searched(argv, env, expected, capsys):
    providers, factories = recording_factories()

    code = main(argv, factories=factories, now=NOW, env=env)

    assert code == EXIT_NOTHING
    assert searched(providers) == [expected]


def test_a_plain_name_that_finds_nothing_points_at_the_other_clouds(capsys):
    providers, factories = recording_factories()

    main(["my-thing"], factories=factories, now=NOW, env={})
    out = capsys.readouterr().out

    assert "No changes found for my-thing in AWS somewhere (last 90 days)." in out
    assert "a provider hint" in out
    assert (
        "No --provider was given, so AWS was assumed. For Azure or Google Cloud pass "
        "--provider azure or --provider gcp, or set WHODID_PROVIDER."
    ) in out


def test_no_other_cloud_hint_when_the_provider_was_explicit(capsys):
    providers, factories = recording_factories()

    main(["my-thing", "--provider", "aws"], factories=factories, now=NOW, env={})

    assert "was assumed" not in capsys.readouterr().out


def test_an_invalid_provider_in_the_environment_is_rejected(capsys):
    providers, factories = recording_factories()

    with pytest.raises(SystemExit) as exit_info:
        main(["my-thing"], factories=factories, now=NOW, env={"WHODID_PROVIDER": "oracle"})

    assert exit_info.value.code == 2
    assert "WHODID_PROVIDER" in capsys.readouterr().err
    assert searched(providers) == []


@pytest.mark.parametrize(
    "argv, fragment",
    [
        (["--provider", "azure", "my-nsg", "--region", "us-east-1"], "--region is an option for AWS"),
        (["--provider", "gcp", "my-vm", "--all-regions"], "--all-regions is an option for AWS"),
        (["sg-0abc1234def567890", "--subscription", "1111"], "--subscription is an option for Azure"),
        (["sg-0abc1234def567890", "--project", "p"], "--project is an option for Google Cloud"),
    ],
)
def test_options_for_another_cloud_are_rejected(argv, fragment, capsys):
    providers, factories = recording_factories()

    with pytest.raises(SystemExit) as exit_info:
        main(argv, factories=factories, now=NOW, env={})

    assert exit_info.value.code == 2
    assert fragment in capsys.readouterr().err
    assert searched(providers) == []


def test_days_are_limited_by_what_each_cloud_keeps(capsys):
    providers, factories = recording_factories()
    providers["gcp"].max_days = 400

    assert main(["--provider", "gcp", "my-vm", "--days", "400"], factories=factories, now=NOW, env={}) == EXIT_NOTHING
    with pytest.raises(SystemExit):
        main(["--provider", "gcp", "my-vm", "--days", "401"], factories=factories, now=NOW, env={})
    with pytest.raises(SystemExit):
        main(["--provider", "aws", "my-thing", "--days", "120"], factories=factories, now=NOW, env={})
    assert "AWS keeps 90 days" in capsys.readouterr().err


def test_aws_without_boto3_says_how_to_install_it(capsys):
    def no_boto3(profile=None, region=None):
        raise ImportError("No module named 'boto3'")

    factories = {"aws": lambda args: AwsProvider(region="us-east-1", context_factory=no_boto3)}

    code = main(["sg-0abc1234def567890"], factories=factories, now=NOW, env={})

    assert code == EXIT_ERROR
    err = capsys.readouterr().err
    assert "pip install boto3" in err
    assert "pipx inject whodid boto3" in err
    # whodid is not on PyPI, so the hint must never tell people to install it from there.
    assert "pip install 'whodid" not in err
    assert "Traceback" not in err


def test_default_factories_build_each_provider_without_touching_the_cloud():
    from argparse import Namespace

    from whodid.providers import FACTORIES

    args = Namespace(region=None, profile=None, all_regions=False, subscription="1111", project="p")
    built = {name: factory(args) for name, factory in FACTORIES.items()}

    assert {name: provider.name for name, provider in built.items()} == {
        "aws": "aws",
        "azure": "azure",
        "gcp": "gcp",
    }
    assert (built["aws"].max_days, built["azure"].max_days, built["gcp"].max_days) == (90, 90, 400)


def test_a_provider_without_a_registered_label_does_not_crash(capsys):
    """Adding a cloud must not need a second edit just to avoid a KeyError."""
    providers, factories = recording_factories()
    oci = RecordingProvider("oci", "Oracle Cloud")
    factories = dict(factories, oci=lambda args: oci)

    code = main(["my-thing"], factories=factories, now=NOW, env={"WHODID_PROVIDER": "aws"})

    assert code == EXIT_NOTHING
