"""AWS back end: CloudTrail event history via ``LookupEvents``."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any, Callable, Iterable, List, Mapping, Optional, Sequence, Tuple

from whodid.model import Change, LookupResult, parse_timestamp
from whodid.providers import is_aws_id
from whodid.providers.aws_classify import classify_caller, describe_identity, is_true
from whodid.providers.base import Provider, Query, SearchOutcome, WhodidError

PAGE_SIZE = 50
# Per name and region: 200 pages is 10,000 events, about 100 seconds at
# CloudTrail's limit of two LookupEvents requests per second.
MAX_PAGES = 200

# In the standard partition, IAM, CloudFront, Route 53 and Organizations
# record their events in this region.
GLOBAL_EVENTS_REGION = "us-east-1"
_GLOBAL_SERVICES = {"iam", "cloudfront", "route53", "organizations"}
_OTHER_PARTITION_PREFIXES = ("cn-", "us-gov-", "us-iso")
# Services whose ARN service name and CloudTrail resource type agree
# (arn:aws:iam:... and AWS::IAM::Role). Only these are compared when
# deciding that a same-named resource belongs to a different service.
_COMPARABLE_SERVICES = {
    "iam",
    "s3",
    "ec2",
    "lambda",
    "rds",
    "dynamodb",
    "kms",
    "sns",
    "sqs",
    "cloudformation",
    "ecs",
    "eks",
    "ecr",
    "secretsmanager",
}

_NO_REGION = (
    "No AWS region configured.\n"
    "Pass --region (for example --region us-east-1) or use --all-regions."
)

_ACCESS_DENIED_CODES = {
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "AuthorizationError",
}
_EXPIRED_CODES = {"ExpiredToken", "ExpiredTokenException", "RequestExpired"}
_BAD_CREDENTIAL_CODES = {
    "UnrecognizedClientException",
    "InvalidClientTokenId",
    "AuthFailure",
    "SignatureDoesNotMatch",
    "InvalidSignatureException",
}

_INSTALL_HINT = (
    "AWS support needs boto3, which is not installed.\n"
    "Install it next to whodid with: pip install boto3\n"
    "(with pipx: pipx inject whodid boto3)"
)


def _is_arn(resource: str) -> bool:
    return resource[:4].lower() == "arn:"


def _short_name(resource: str) -> Optional[str]:
    """The bare id or name inside an ARN, when it can be derived safely.

    Only plain ``type/name``, ``type:name`` and bare-name ARNs are handled.
    Version qualifiers, aliases, wildcards and S3 object keys are left
    alone: guessing a name from those would search for something else.
    """
    if not _is_arn(resource):
        return None
    parts = resource.split(":", 5)
    if len(parts) != 6:
        return None
    service, tail = parts[2].lower(), parts[5]
    if not tail or "*" in tail:
        return None
    if service == "s3":
        short = tail if "/" not in tail else None  # a bucket, never an object key
    elif service == "iam":
        short = tail.rsplit("/", 1)[-1] if "/" in tail else None  # role/optional/path/name
    elif tail.count("/") == 1 and ":" not in tail:
        short = tail.split("/", 1)[1]
    elif tail.count(":") == 1 and "/" not in tail:
        short = tail.split(":", 1)[1]
    elif "/" not in tail and ":" not in tail:
        short = tail
    else:
        short = None
    if not short or short.isdigit():
        return None
    return short


def _resources(event: Mapping[str, Any]) -> List[Mapping[str, Any]]:
    listed = event.get("Resources")
    return [item for item in listed if isinstance(item, dict)] if isinstance(listed, list) else []


def _matched(
    resources: Sequence[Mapping[str, Any]], names: Optional[Sequence[str]]
) -> Tuple[Optional[str], bool]:
    """Describe which of the event's resources matched the lookup.

    Returns a label and whether the match was by name. An ARN or an id
    AWS generated names one resource; a plain name such as ``deploy`` can
    be a role, a bucket and a function at once.
    """
    wanted = set(names or [])
    for resource in resources:
        name = resource.get("ResourceName")
        if isinstance(name, str) and name in wanted:
            kind = str(resource.get("ResourceType") or "").replace("AWS::", "", 1)
            label = (kind + " " + (_short_name(name) or name)).strip()
            return label, not (_is_arn(name) or is_aws_id(name))
    return None, False


def _target(resources: Sequence[Mapping[str, Any]], names: Optional[Sequence[str]]) -> Optional[str]:
    return _matched(resources, names)[0]


def _arn_service(resource: str) -> Optional[str]:
    """The service of an ARN, when it is one whose resource types can be compared."""
    if not _is_arn(resource):
        return None
    parts = resource.split(":", 5)
    if len(parts) != 6:
        return None
    service = parts[2].lower()
    return service if service in _COMPARABLE_SERVICES else None


def _type_service(resource_type: Any) -> Optional[str]:
    parts = str(resource_type or "").split("::")
    if len(parts) == 3 and parts[0] == "AWS" and parts[1].lower() in _COMPARABLE_SERVICES:
        return parts[1].lower()
    return None


def _other_service(event: Mapping[str, Any], name: str, service: str) -> bool:
    """True when the event's resource called ``name`` belongs to another service.

    Used when an ARN was looked up by its bare name as well: an S3 bucket
    called ``deploy`` is not the IAM role ``deploy``. An event is kept
    unless every resource with that name has a known, different service.
    """
    services = [
        _type_service(item.get("ResourceType"))
        for item in _resources(event)
        if item.get("ResourceName") == name
    ]
    return bool(services) and all(found is not None and found != service for found in services)


def parse_event(
    event: Mapping[str, Any],
    region: Optional[str] = None,
    names: Optional[Sequence[str]] = None,
) -> Change:
    """Convert one item of a ``LookupEvents`` response into a :class:`Change`."""
    try:
        detail = json.loads(event.get("CloudTrailEvent") or "{}")
    except (TypeError, ValueError):
        detail = {}
    if not isinstance(detail, dict):
        detail = {}

    identity = detail.get("userIdentity")
    if not isinstance(identity, dict):
        identity = {}
    user_agent = detail.get("userAgent")
    if not isinstance(user_agent, str):
        user_agent = None
    resources = _resources(event)
    target, by_name = _matched(resources, names)
    caller = classify_caller(identity, user_agent, detail.get("sessionCredentialFromConsole"))

    read_only = event.get("ReadOnly")
    if read_only is None:
        read_only = detail.get("readOnly")

    return Change(
        provider="aws",
        event_id=str(event.get("EventId") or detail.get("eventID") or ""),
        time=parse_timestamp(event.get("EventTime") or detail.get("eventTime")),
        who=describe_identity(identity, event.get("Username")),
        identity_type=identity.get("type"),
        event_name=str(event.get("EventName") or detail.get("eventName") or "?"),
        event_source=event.get("EventSource") or detail.get("eventSource"),
        how=caller.kind,
        how_label=caller.label,
        user_agent=user_agent,
        region=detail.get("awsRegion") or region,
        source_ip=detail.get("sourceIPAddress"),
        read_only=is_true(read_only),
        error_code=detail.get("errorCode"),
        error_message=detail.get("errorMessage"),
        resources=[{"type": r.get("ResourceType"), "name": r.get("ResourceName")} for r in resources],
        target=target,
        request=detail.get("requestParameters"),
        by_name=by_name,
    )


def candidate_names(resource: str) -> List[str]:
    """Names to look up for what the user typed.

    CloudTrail records some resources by ARN and others by bare id or
    name, so for an ARN the bare name is searched as well.
    """
    names = [resource]
    short = _short_name(resource)
    if short and short not in names:
        names.append(short)
    return names


def arn_region(resource: str) -> Optional[str]:
    """Return the region to search for an ARN, if the ARN settles it.

    Global services have no region in their ARNs; in the standard
    partition their events are recorded in us-east-1.
    """
    if not _is_arn(resource):
        return None
    parts = resource.split(":", 5)
    if len(parts) != 6:
        return None
    if parts[3]:
        return parts[3]
    if parts[1] == "aws" and parts[2].lower() in _GLOBAL_SERVICES:
        return GLOBAL_EVENTS_REGION
    return None


def lookup_resource(
    client: Any,
    names: Iterable[str],
    start: datetime,
    end: datetime,
    include_read_only: bool = False,
    include_failed: bool = False,
    limit: Optional[int] = None,
    max_pages: Optional[int] = None,
) -> LookupResult:
    """Fetch events for ``names`` from one region, newest first.

    ``client`` is a boto3 CloudTrail client. Each name is searched for up
    to ``limit`` events, and only then are the results merged, sorted and
    trimmed: stopping at the first name that fills the limit would return
    older events and miss newer ones recorded under the other name.
    """
    names = list(names)
    max_pages = MAX_PAGES if max_pages is None else max_pages
    # Set when the lookup is for an ARN: hits on its bare name are checked.
    arn_service = _arn_service(names[0]) if names else None
    region = getattr(getattr(client, "meta", None), "region_name", None)
    paginator = client.get_paginator("lookup_events")
    result = LookupResult()
    seen = set()

    for name in names:
        kept = 0
        pages_read = 0
        pages = paginator.paginate(
            LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": name}],
            StartTime=start,
            EndTime=end,
            PaginationConfig={"PageSize": PAGE_SIZE},
        )
        for page in pages:
            pages_read += 1
            for raw in page.get("Events", []):
                if arn_service and name != names[0] and _other_service(raw, name, arn_service):
                    continue
                change = parse_event(raw, region, names)
                if change.event_id and change.event_id in seen:
                    continue
                seen.add(change.event_id)
                if result.add(change, include_read_only, include_failed):
                    kept += 1
                if limit is not None and kept >= limit:
                    break
            if limit is not None and kept >= limit:
                break
            if pages_read >= max_pages and page.get("NextToken"):
                result.capped = True
                break

    result.sort()
    if limit is not None:
        result.changes = result.changes[:limit]
    return result


class AwsContext:
    """The real AWS environment: a boto3 session and the clients made from it.

    Tests replace this with a fake that hands out stubbed clients, so the
    test suite never touches real credentials.
    """

    def __init__(self, profile: Optional[str] = None, region: Optional[str] = None) -> None:
        import boto3

        self._session = boto3.Session(profile_name=profile, region_name=region)

    @property
    def default_region(self) -> Optional[str]:
        return self._session.region_name

    def all_regions(self) -> List[str]:
        partition = "aws"
        if self._session.region_name:
            try:
                partition = self._session.get_partition_for_region(self._session.region_name)
            except Exception:  # unknown region name: fall back to the main partition
                partition = "aws"
        return sorted(self._session.get_available_regions("cloudtrail", partition_name=partition))

    def client(self, region: str) -> Any:
        from botocore.config import Config

        config = Config(retries={"max_attempts": 8, "mode": "standard"})
        return self._session.client("cloudtrail", region_name=region, config=config)


def _aws_message(error: Any) -> str:
    try:
        return str(error.response["Error"].get("Message") or "").strip()
    except Exception:
        return ""


def explain_error(error: BaseException, region: Optional[str] = None) -> str:
    """Translate a boto3/botocore error into a message a person can act on."""
    if isinstance(error, ImportError):
        return _INSTALL_HINT
    try:
        from botocore import exceptions as bx
    except ImportError:
        return _INSTALL_HINT

    where = " in {}".format(region) if region else ""

    if isinstance(error, bx.ProfileNotFound):
        return "{}\nList your profiles with: aws configure list-profiles".format(error)
    if isinstance(error, (bx.NoCredentialsError, bx.PartialCredentialsError)):
        return (
            "No AWS credentials found.\n"
            "Run `aws configure` or `aws sso login`, set AWS_PROFILE, or pass --profile."
        )
    sso_errors = tuple(
        getattr(bx, name)
        for name in ("SSOTokenLoadError", "UnauthorizedSSOTokenError", "TokenRetrievalError")
        if hasattr(bx, name)
    )
    if sso_errors and isinstance(error, sso_errors):
        return "Your AWS SSO session has expired or is missing.\nRun `aws sso login` and try again."
    if isinstance(error, bx.NoRegionError):
        return _NO_REGION
    if isinstance(error, (bx.EndpointConnectionError, bx.ConnectTimeoutError, bx.ReadTimeoutError)):
        return "Could not reach CloudTrail{}.\nCheck the region name and your network connection.".format(where)
    if isinstance(error, bx.ClientError):
        code = str(error.response.get("Error", {}).get("Code") or "")
        detail = _aws_message(error)
        said = "\nAWS said: {}".format(detail) if detail else ""
        if code in _ACCESS_DENIED_CODES:
            return (
                "Access denied: these credentials are not allowed to call cloudtrail:LookupEvents{}.\n"
                "Ask for a policy that allows cloudtrail:LookupEvents "
                "(the AWS managed policy AWSCloudTrail_ReadOnlyAccess includes it).{}"
            ).format(where, said)
        if code in _EXPIRED_CODES:
            return "Your AWS credentials have expired.\nRefresh them (for example `aws sso login`) and try again."
        if code in _BAD_CREDENTIAL_CODES:
            return (
                "AWS rejected these credentials{}.\n"
                "Check that they are valid and that the region is enabled for your account.{}"
            ).format(where, said)
        if code == "ThrottlingException":
            return "CloudTrail is throttling requests{}. Wait a moment and try again.".format(where)
        return "CloudTrail returned an error{} ({}).{}".format(where, code or "unknown", said)
    return "Unexpected error: {}".format(error)


def _error_code(error: BaseException) -> str:
    """A short reason for a failed region: the AWS error code, or the exception name."""
    response = getattr(error, "response", None)
    if isinstance(response, dict):
        code = str(response.get("Error", {}).get("Code") or "")
        if code:
            return code
    return type(error).__name__


def _is_fatal_everywhere(error: BaseException) -> bool:
    """Errors that would repeat in every region, so there is no point continuing."""
    from botocore import exceptions as bx

    names = (
        "NoCredentialsError",
        "PartialCredentialsError",
        "ProfileNotFound",
        "SSOTokenLoadError",
        "UnauthorizedSSOTokenError",
        "TokenRetrievalError",
    )
    kinds = tuple(getattr(bx, name) for name in names if hasattr(bx, name))
    if isinstance(error, kinds):
        return True
    if isinstance(error, bx.ClientError):
        return str(error.response.get("Error", {}).get("Code") or "") in _EXPIRED_CODES
    return False


class AwsProvider(Provider):
    name = "aws"
    label = "AWS"
    max_days = 90  # CloudTrail event history keeps management events for 90 days

    def __init__(
        self,
        region: Optional[str] = None,
        profile: Optional[str] = None,
        all_regions: bool = False,
        context_factory: Callable[..., Any] = AwsContext,
    ) -> None:
        self.region = region
        self.profile = profile
        self.all_regions = all_regions
        self._context_factory = context_factory

    def search(self, query: Query) -> SearchOutcome:
        try:
            context = self._context_factory(profile=self.profile, region=self.region)
        except Exception as error:
            raise WhodidError(explain_error(error)) from error

        if self.all_regions:
            regions = list(context.all_regions())
            scope = "all regions"
        else:
            region = self.region or arn_region(query.resource) or context.default_region
            if not region:
                raise WhodidError(_NO_REGION)
            regions = [region]
            scope = region

        result, warnings = self._search_regions(context, regions, query)

        if result.capped:
            warnings.append(
                "Stopped after {} pages of CloudTrail events; older events were not read. "
                "Narrow the search with --days or --limit.".format(MAX_PAGES)
            )

        hints = [
            "CloudTrail matches the id or name exactly; if a name finds nothing try the ARN, "
            "and the other way round"
        ]
        if not self.all_regions:
            region = regions[0]
            if region != GLOBAL_EVENTS_REGION and not region.startswith(_OTHER_PARTITION_PREFIXES):
                hints.append(
                    "IAM, CloudFront and Route 53 log to {0}: try --region {0}".format(GLOBAL_EVENTS_REGION)
                )
            hints.append("the resource may live in another region: try --all-regions")
        hints.append(
            "only management events from the last {} days are searchable, "
            "and new events take a few minutes to appear".format(self.max_days)
        )
        return SearchOutcome(result, scope, warnings, hints, show_region=self.all_regions)

    def _search_regions(
        self, context: Any, regions: Sequence[str], query: Query
    ) -> Tuple[LookupResult, List[str]]:
        """Look the resource up in each region and merge the results.

        With one region any error is raised. With several, a region that
        fails (not enabled, denied by policy, unreachable) is skipped with a
        warning, unless every region fails.
        """
        names = candidate_names(query.resource)

        def one(client: Any) -> LookupResult:
            return lookup_resource(
                client,
                names,
                query.start,
                query.end,
                include_read_only=query.include_read_only,
                include_failed=query.include_failed,
                limit=query.limit,
            )

        try:
            # Clients are created here, on one thread; boto3 sessions are not thread-safe.
            clients = [(region, context.client(region)) for region in regions]
        except Exception as error:
            raise WhodidError(explain_error(error)) from error

        if len(clients) == 1:
            region, client = clients[0]
            try:
                return one(client), []
            except Exception as error:
                raise WhodidError(explain_error(error, region)) from error

        merged = LookupResult()
        warnings: List[str] = []
        failures: List[Tuple[str, BaseException]] = []
        with ThreadPoolExecutor(max_workers=min(8, max(1, len(clients)))) as pool:
            futures = [(region, pool.submit(one, client)) for region, client in clients]
            for region, future in futures:
                try:
                    merged.merge(future.result())
                except Exception as error:
                    if _is_fatal_everywhere(error):
                        raise WhodidError(explain_error(error)) from error
                    failures.append((region, error))

        if failures and len(failures) == len(clients):
            region, error = failures[0]
            raise WhodidError(explain_error(error, region)) from error
        # A region that rejects the credentials outright is one this account
        # has not enabled. Anything else means the answer may be incomplete.
        not_enabled = [r for r, e in failures if _error_code(e) in _BAD_CREDENTIAL_CODES]
        broken = [(r, e) for r, e in failures if _error_code(e) not in _BAD_CREDENTIAL_CODES]
        if not_enabled:
            warnings.append(
                "Skipped {} region(s) not enabled for this account: {}".format(
                    len(not_enabled), ", ".join(not_enabled)
                )
            )
        if broken:
            warnings.append(
                "Could not search {} region(s), so results may be incomplete: {}".format(
                    len(broken), ", ".join("{} ({})".format(r, _error_code(e)) for r, e in broken)
                )
            )

        # The same global-service event can surface in more than one region.
        unique = {}
        for change in merged.changes:
            unique.setdefault(change.event_id or id(change), change)
        merged.changes = list(unique.values())
        merged.sort()
        if query.limit is not None:
            merged.changes = merged.changes[: query.limit]
        return merged, warnings
