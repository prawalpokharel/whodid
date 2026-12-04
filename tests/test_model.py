from datetime import datetime, timedelta, timezone

import pytest

from whodid.model import EPOCH, format_timestamp, parse_timestamp, path_segment_match


@pytest.mark.parametrize(
    "text, expected",
    [
        ("2026-11-30T14:02:11Z", datetime(2026, 11, 30, 14, 2, 11, tzinfo=timezone.utc)),
        # Azure sends seven fractional digits, Google Cloud up to nine.
        ("2026-11-30T14:02:11.1234567Z", datetime(2026, 11, 30, 14, 2, 11, 123456, tzinfo=timezone.utc)),
        ("2026-11-30T14:02:11.123456789Z", datetime(2026, 11, 30, 14, 2, 11, 123456, tzinfo=timezone.utc)),
        ("2026-11-30T14:02:11.5Z", datetime(2026, 11, 30, 14, 2, 11, 500000, tzinfo=timezone.utc)),
        ("2026-11-30T14:02:11", datetime(2026, 11, 30, 14, 2, 11, tzinfo=timezone.utc)),
        ("2026-11-30T16:02:11+02:00", datetime(2026, 11, 30, 14, 2, 11, tzinfo=timezone.utc)),
        ("2026-11-30T09:02:11-0500", datetime(2026, 11, 30, 14, 2, 11, tzinfo=timezone.utc)),
    ],
)
def test_parse_timestamp(text, expected):
    assert parse_timestamp(text) == expected


@pytest.mark.parametrize("junk", [None, "", "yesterday", "2026-13-45T00:00:00Z", 12345])
def test_unparseable_timestamps_do_not_raise(junk):
    assert parse_timestamp(junk) == EPOCH


def test_naive_datetimes_are_treated_as_utc():
    assert parse_timestamp(datetime(2026, 1, 2, 3, 4)).utcoffset() == timedelta(0)


def test_format_timestamp_converts_to_utc():
    plus_two = timezone(timedelta(hours=2))
    assert format_timestamp(datetime(2026, 11, 30, 16, 2, 11, tzinfo=plus_two)) == "2026-11-30T14:02:11Z"


@pytest.mark.parametrize(
    "path, wanted, expected",
    [
        ("projects/p/zones/z/instances/my-vm", "my-vm", True),
        ("projects/p/zones/z/instances/my-vm/disks/d1", "my-vm", True),
        ("projects/p/zones/z/instances/my-vm-2", "my-vm", False),
        ("projects/p/zones/z/instances/not-my-vm", "my-vm", False),
        ("projects/p/zones/z/instances/my-vm", "instances/my-vm", True),
        ("projects/p/zones/z/instances/my-vm", "projects/p/zones/z/instances/my-vm", True),
        ("/subscriptions/s/resourceGroups/RG/providers/X/y/My-NSG", "my-nsg", True),
        ("projects/p/zones/z/instances/my-vm", "", False),
        ("", "my-vm", False),
    ],
)
def test_path_segment_match(path, wanted, expected):
    assert path_segment_match(path, wanted) is expected


def test_the_package_version_matches_pyproject():
    import pathlib
    import re

    import whodid

    text = (pathlib.Path(__file__).parent.parent / "pyproject.toml").read_text()
    assert re.search(r'^version = "(.+)"$', text, re.MULTILINE).group(1) == whodid.__version__
