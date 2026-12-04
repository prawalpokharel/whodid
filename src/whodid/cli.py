"""Command-line entry point for whodid."""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, List, Mapping, Optional, Sequence, Tuple

from whodid import __version__
from whodid.model import LookupResult
from whodid.providers import (
    DEFAULT_PROVIDER,
    FACTORIES,
    LABELS,
    PROVIDER_ENV,
    PROVIDER_NAMES,
    detect_provider,
)
from whodid.providers.base import Provider, Query, WhodidError
from whodid.render import render_json, render_table
from whodid.tools import printable

EXIT_FOUND = 0
EXIT_NOTHING = 1
EXIT_ERROR = 2
EXIT_INTERRUPTED = 130

DEFAULT_DAYS = 90
DEBUG_ENV = "WHODID_DEBUG"
ISSUES_URL = "https://github.com/prawalpokharel/whodid/issues"

# Options that only make sense for one cloud: (attribute, flag, provider).
_PROVIDER_OPTIONS = (
    ("region", "--region", "aws"),
    ("profile", "--profile", "aws"),
    ("all_regions", "--all-regions", "aws"),
    ("subscription", "--subscription", "azure"),
    ("project", "--project", "gcp"),
)


def _label(name: str) -> str:
    return LABELS.get(name, name)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="whodid",
        description=(
            "Show who created or changed a cloud resource, when, and how "
            "(console, Terraform, CLI, SDK, ...), newest first. "
            "Reads the audit log your cloud already keeps: AWS CloudTrail, "
            "the Azure Activity Log, or Google Cloud Audit Logs."
        ),
        epilog=(
            "examples:\n"
            "  whodid sg-0abc1234def567890                        # AWS, by resource id\n"
            "  whodid my-role --region us-east-1                  # AWS, IAM events live in us-east-1\n"
            "  whodid --provider azure my-nsg                     # Azure, by name\n"
            "  whodid /subscriptions/<id>/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/my-nsg\n"
            "  whodid --provider gcp my-vm --project my-project   # Google Cloud\n"
            "\n"
            "The cloud is detected from ARNs, AWS ids, Azure resource ids and Google\n"
            "resource names. For a plain name, pass --provider or set WHODID_PROVIDER;\n"
            "otherwise AWS is assumed.\n"
            "\n"
            "exit status: 0 events found, 1 nothing found, 2 error, 130 interrupted"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("resource", help="resource id or name as it appears in the audit log")
    parser.add_argument(
        "--provider",
        choices=PROVIDER_NAMES,
        help="cloud to search (default: detected from the resource, then $WHODID_PROVIDER, then aws)",
    )
    parser.add_argument(
        "-d",
        "--days",
        type=int,
        default=None,
        help="how many days back to search (default: {}; AWS and Azure keep 90, Google Cloud 400)".format(
            DEFAULT_DAYS
        ),
    )
    parser.add_argument("-n", "--limit", type=int, help="show at most this many events")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    parser.add_argument(
        "--include-read-only",
        action="store_true",
        help="also show read-only events; on Google Cloud this also searches Data Access logs",
    )
    parser.add_argument(
        "--include-failed",
        action="store_true",
        help="also show calls that failed",
    )
    parser.add_argument("--local-time", action="store_true", help="show times in your local timezone")

    aws = parser.add_argument_group("AWS options")
    aws.add_argument(
        "-r", "--region", help="region to search (default: the ARN's region, then your configured region)"
    )
    aws.add_argument("-p", "--profile", help="AWS profile to use")
    aws.add_argument("-a", "--all-regions", action="store_true", help="search every region")

    azure = parser.add_argument_group("Azure options")
    azure.add_argument(
        "-s", "--subscription", help="subscription id to search (default: your current az subscription)"
    )

    gcp = parser.add_argument_group("Google Cloud options")
    gcp.add_argument("--project", help="project id to search (default: your current gcloud project)")

    parser.add_argument("--version", action="version", version="whodid " + __version__)
    return parser


def choose_provider(
    resource: str, explicit: Optional[str], env: Mapping[str, str], parser: argparse.ArgumentParser
) -> Tuple[str, bool]:
    """Return the cloud to search and whether it was only assumed."""
    if explicit:
        return explicit, False
    detected = detect_provider(resource)
    if detected:
        return detected, False
    from_env = (env.get(PROVIDER_ENV) or "").strip().lower()
    if from_env:
        if from_env not in PROVIDER_NAMES:
            parser.error(
                "{} is set to '{}'; expected one of: {}".format(
                    PROVIDER_ENV, from_env, ", ".join(PROVIDER_NAMES)
                )
            )
        return from_env, False
    return DEFAULT_PROVIDER, True


def _assumed_note(name: str) -> str:
    others = [other for other in PROVIDER_NAMES if other != name]
    return "No --provider was given, so {} was assumed. For {} pass {}, or set {}.".format(
        _label(name),
        " or ".join(_label(other) for other in others),
        " or ".join("--provider " + other for other in others),
        PROVIDER_ENV,
    )


def _plural(count: int, noun: str) -> str:
    return "{} {}{}".format(count, noun, "" if count == 1 else "s")


def _hidden_notes(result: LookupResult, limit: Optional[int]) -> List[str]:
    # With --limit the search stops early, so the counts are a lower bound.
    prefix = "at least " if result.full(limit) else ""
    notes = []
    if result.hidden_read_only:
        notes.append(
            "{}{} hidden (--include-read-only to show)".format(
                prefix, _plural(result.hidden_read_only, "read-only event")
            )
        )
    if result.hidden_failed:
        notes.append(
            "{}{} hidden (--include-failed to show)".format(
                prefix, _plural(result.hidden_failed, "failed call")
            )
        )
    return notes


def main(
    argv: Optional[Sequence[str]] = None,
    factories: Optional[Mapping[str, Callable[[Any], Provider]]] = None,
    now: Optional[datetime] = None,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    """Run whodid and return its exit status. Never lets a traceback through."""
    env = os.environ if env is None else env
    try:
        status = _run(argv, FACTORIES if factories is None else factories, now, env)
        sys.stdout.flush()
        return status
    except KeyboardInterrupt:
        print("whodid: interrupted", file=sys.stderr)
        return EXIT_INTERRUPTED
    except BrokenPipeError:
        # The reader (head, less) closed the pipe early; that is not an error.
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError, AttributeError):
            pass
        return EXIT_FOUND
    except Exception as error:  # a response shaped in a way no back end expected
        if env.get(DEBUG_ENV):
            raise
        # The exception text is not printed: it may quote data from the request.
        print(
            "whodid: unexpected error ({}). This is a bug: please report it at {}\n"
            "whodid: set {}=1 to see the traceback.".format(type(error).__name__, ISSUES_URL, DEBUG_ENV),
            file=sys.stderr,
        )
        return EXIT_ERROR


def _run(
    argv: Optional[Sequence[str]],
    factories: Mapping[str, Callable[[Any], Provider]],
    now: Optional[datetime],
    env: Mapping[str, str],
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    resource = args.resource.strip()
    if not resource.strip("/"):
        parser.error("resource must not be empty")
    if args.limit is not None and args.limit < 1:
        parser.error("--limit must be at least 1")
    if args.all_regions and args.region:
        parser.error("use either --region or --all-regions, not both")

    name, assumed = choose_provider(resource, args.provider, env, parser)
    for attribute, flag, owner in _PROVIDER_OPTIONS:
        if getattr(args, attribute) and owner != name:
            parser.error(
                "{} is an option for {}, but this search uses {}. "
                "Pass --provider {} if that is what you meant.".format(
                    flag, _label(owner), _label(name), owner
                )
            )

    def fail(error: WhodidError) -> int:
        print("whodid: " + str(error), file=sys.stderr)
        if assumed:
            print("whodid: " + _assumed_note(name), file=sys.stderr)
        return EXIT_ERROR

    try:
        provider = factories[name](args)
    except WhodidError as error:
        return fail(error)

    days = DEFAULT_DAYS if args.days is None else args.days
    if not 1 <= days <= provider.max_days:
        parser.error(
            "--days must be between 1 and {0}; {1} keeps {0} days of audit history".format(
                provider.max_days, provider.label
            )
        )

    end = now or datetime.now(timezone.utc)
    query = Query(
        resource=resource,
        start=end - timedelta(days=days),
        end=end,
        include_read_only=args.include_read_only,
        include_failed=args.include_failed,
        limit=args.limit,
    )
    try:
        outcome = provider.search(query)
    except WhodidError as error:
        return fail(error)

    result = outcome.result
    for warning in outcome.warnings:
        print("whodid: " + warning, file=sys.stderr)

    where = "{} {}".format(provider.label, outcome.scope)
    window = "last {}".format(_plural(days, "day"))
    notes = _hidden_notes(result, args.limit)

    hints: List[str] = []
    if not result.changes and not notes:
        # When events exist but are hidden, the name was right: skip the spelling advice.
        hints = list(outcome.hints)
        if assumed:
            hints.append(_assumed_note(name))

    if args.json:
        # stdout stays pure JSON; everything a person needs goes to stderr.
        print(render_json(result.changes))
        if not result.changes:
            print("whodid: no changes found for {} in {} ({})".format(resource, where, window), file=sys.stderr)
        for line in notes + hints:
            print("whodid: " + line, file=sys.stderr)
        return EXIT_FOUND if result.changes else EXIT_NOTHING

    if not result.changes:
        print("No changes found for {} in {} ({}).".format(resource, where, window))
        for note in notes:
            print("  " + note)
        if hints:
            print("Things to check:")
            for hint in hints:
                print("  - " + hint)
        return EXIT_NOTHING

    # More than one distinct resource matched: say which event belongs to which.
    targets = sorted({change.target for change in result.changes if change.target})
    show_resource = len(targets) > 1

    print("{} - {} - {} - {}".format(resource, where, window, _plural(len(result.changes), "event")))
    if len(targets) == 1 and any(change.by_name for change in result.changes):
        # One resource matched, but by name: say which, since a role, a
        # bucket and a function can all be called the same thing.
        print("Matched by name: {}".format(printable(targets[0])))
    print()
    print(
        render_table(
            result.changes,
            show_region=outcome.show_region,
            local_time=args.local_time,
            show_resource=show_resource,
        )
    )
    if notes:
        print()
        for note in notes:
            print(note)
    return EXIT_FOUND


if __name__ == "__main__":
    sys.exit(main())
