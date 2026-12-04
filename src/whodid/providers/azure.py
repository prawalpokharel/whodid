"""Azure back end: the subscription Activity Log, read over plain HTTPS.

The Activity Log records control-plane writes, deletes and actions for 90
days. It does not record a user agent, so HOW is coarser here than on AWS
or Google Cloud: it is derived from the application that requested the
token (portal, Azure CLI, Azure PowerShell) or from the identity type.
"""

from __future__ import annotations

import json
import os
import re
from datetime import timedelta
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
from urllib.parse import quote, urlsplit

from whodid.model import Change, LookupResult, format_timestamp, parse_timestamp, path_segment_match
from whodid.providers import _http
from whodid.providers.base import Provider, Query, SearchOutcome, WhodidError
from whodid.tools import Caller, clip

ARM = "https://management.azure.com"
ARM_HOST = "management.azure.com"
API_VERSION = "2015-04-01"
# A safety valve for name-only searches across a busy subscription.
MAX_PAGES = 200

TOKEN_ENV = "WHODID_AZURE_TOKEN"
SUBSCRIPTION_ENV = "AZURE_SUBSCRIPTION_ID"

# Microsoft's published first-party application ids.
KNOWN_APPS = {
    "c44b4083-3bb0-49c1-b47d-974e53cbdf3c": Caller("console", "Portal"),
    "04b07795-8ddb-461a-bbee-02f9e1bf7b46": Caller("cli", "Azure CLI"),
    "1950a258-227b-4e31-a9cf-717495945fc2": Caller("powershell", "Azure PowerShell"),
}

_GUID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$", re.IGNORECASE)
_RESOURCE_ID = re.compile(r"^/subscriptions/([^/]+)(?:/resourceGroups/([^/]+))?", re.IGNORECASE)
_SAFE_GROUP = re.compile(r"^[-\w.()]+$")
_TERMINAL = ("succeeded", "failed")
# Claims that carry a person's sign-in or display name.
_NAME_CLAIMS = (
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
    "name",
)


def _value(field: Any) -> str:
    """Activity Log fields are ``{"value": ..., "localizedValue": ...}`` objects."""
    if isinstance(field, dict):
        return str(field.get("value") or "")
    return str(field or "")


def parse_resource(resource: str) -> Tuple[Optional[str], Optional[str]]:
    """Return the subscription and resource group named in a resource id."""
    match = _RESOURCE_ID.match(resource)
    if not match:
        return None, None
    return match.group(1), match.group(2)


def resource_names(resource_id: str) -> List[str]:
    """The resource names in an Azure resource id, without their containers.

    ``/subscriptions/S/resourceGroups/G/providers/NS/typeA/a/typeB/b`` gives
    ``["a", "b"]``. The subscription, resource group, provider namespace
    and type segments are not names: a resource group called ``shop`` must
    not make every resource inside it match a search for ``shop``. A
    resource group's own id gives the group name.
    """
    parts = [part for part in resource_id.strip("/").split("/") if part]
    lowered = [part.lower() for part in parts]
    if "providers" not in lowered:
        if len(parts) == 4 and lowered[2] == "resourcegroups":
            return [parts[3]]
        return []
    names = []
    index = 0
    while index < len(parts):
        if lowered[index] != "providers":
            index += 1
            continue
        cursor = index + 2  # skip "providers" and the namespace
        while cursor + 1 < len(parts) and lowered[cursor] != "providers":
            names.append(parts[cursor + 1])
            cursor += 2
        index = cursor
    return names


def resource_matches(resource_id: str, wanted: str) -> bool:
    """Does an event's ``resourceId`` refer to what the user asked about?

    A full resource id matches itself and its child resources (a rule
    inside a network security group is a change to that group). A bare
    name matches resources with exactly that name, and their children. A
    partial path such as ``virtualMachines/web`` matches whole segments.
    Azure ids are case-insensitive.
    """
    if wanted.startswith("/"):
        target = wanted.rstrip("/").lower()
        candidate = resource_id.rstrip("/").lower()
        return candidate == target or candidate.startswith(target + "/")
    if "/" in wanted.strip("/"):
        return path_segment_match(resource_id, wanted)
    name = wanted.strip("/").lower()
    return bool(name) and name in (found.lower() for found in resource_names(resource_id))


def short_target(resource_id: str) -> Optional[str]:
    """A compact label for a resource id: ``group/type/name[/type/name]``."""
    if not resource_id:
        return None
    _, group = parse_resource(resource_id)
    lowered = resource_id.lower()
    marker = lowered.find("/providers/")
    if marker < 0:
        return group or resource_id
    tail = resource_id[marker + len("/providers/"):].split("/", 1)
    path = tail[1] if len(tail) == 2 else tail[0]
    return "{}/{}".format(group, path) if group else path


def _request_body(properties: Mapping[str, Any]) -> Optional[Any]:
    body = properties.get("requestbody")
    if not body:
        return None
    try:
        return json.loads(body) if isinstance(body, str) else body
    except ValueError:
        return body


def _trusted_next_link(link: str) -> bool:
    """Only Azure Resource Manager may receive the token on the next request."""
    try:
        parts = urlsplit(link)
    except ValueError:
        return False
    # The whole authority is compared, not the parsed host name: a link such
    # as https://evil.example\@management.azure.com/ parses to the right
    # host but need not be sent there.
    return parts.scheme == "https" and parts.netloc.lower() in (ARM_HOST, ARM_HOST + ":443")


def describe_caller(record: Mapping[str, Any]) -> Tuple[str, str, Caller]:
    """Return (who, identity type, how) for one Activity Log record."""
    claims = record.get("claims")
    if not isinstance(claims, dict):
        claims = {}
    caller = str(record.get("caller") or "").strip()
    app_id = str(claims.get("appid") or claims.get("azp") or "").lower()
    managed_identity = str(claims.get("xms_mirid") or "")

    if "@" in caller:
        how = KNOWN_APPS.get(app_id)
        if how is None:
            how = Caller("unknown", "App " + app_id) if app_id else Caller("unknown", "Unknown")
        return caller, "user", how
    if managed_identity:
        name = managed_identity.rstrip("/").rsplit("/", 1)[-1]
        return "managed identity " + name, "managed-identity", Caller("managed-identity", "Managed identity")
    if _GUID.match(caller):
        # Some records name a person by object id instead of sign-in name.
        # The portal, Azure CLI and Azure PowerShell apps only act for users.
        known = KNOWN_APPS.get(app_id)
        if known is not None or str(claims.get("idtyp") or "").lower() == "user":
            name = next((str(claims[key]) for key in _NAME_CLAIMS if claims.get(key)), "")
            how = known
            if how is None:
                how = Caller("unknown", "App " + app_id) if app_id else Caller("unknown", "Unknown")
            return name or "user " + caller, "user", how
        who = "app " + app_id if app_id else "principal " + caller
        return who, "service-principal", Caller("service-principal", "Service principal")
    if caller:
        return caller, "unknown", Caller("unknown", "Unknown")
    return "unknown", "unknown", Caller("unknown", "Unknown")


def parse_record(record: Mapping[str, Any]) -> Change:
    """Convert one Activity Log record into a :class:`Change`."""
    who, identity_type, how = describe_caller(record)
    status = _value(record.get("status"))
    failed = status.lower() == "failed"
    properties = record.get("properties")
    if not isinstance(properties, dict):
        properties = {}
    http = record.get("httpRequest")
    if not isinstance(http, dict):
        http = {}

    error_code = None
    error_message = None
    if failed:
        error_code = _value(record.get("subStatus")) or "Failed"
        error_message = clip(str(properties.get("statusMessage") or ""), 300) or None

    return Change(
        provider="azure",
        event_id=str(record.get("eventDataId") or record.get("id") or ""),
        time=parse_timestamp(record.get("eventTimestamp")),
        who=who,
        identity_type=identity_type,
        event_name=_value(record.get("operationName")) or "?",
        event_source=_value(record.get("resourceProviderName")) or None,
        how=how.kind,
        how_label=how.label,
        user_agent=None,
        region=None,
        source_ip=http.get("clientIpAddress"),
        read_only=False,
        error_code=error_code,
        error_message=error_message,
        resources=[
            {
                "type": _value(record.get("resourceType")) or None,
                "name": record.get("resourceId"),
            }
        ],
        target=short_target(str(record.get("resourceId") or "")),
        request=_request_body(properties),
    )


def collapse_operations(records: List[Mapping[str, Any]]) -> List[Mapping[str, Any]]:
    """Keep one record per operation.

    Azure logs the same operation several times as it progresses (Started,
    Accepted, Succeeded or Failed). The final record is the one that says
    what happened; if an operation has none, its newest record is kept.
    """
    groups: Dict[Tuple[str, str, str], List[Mapping[str, Any]]] = {}
    for record in records:
        key = (
            str(record.get("operationId") or record.get("eventDataId") or id(record)),
            _value(record.get("operationName")),
            str(record.get("resourceId") or "").lower(),
        )
        groups.setdefault(key, []).append(record)

    chosen = []
    for group in groups.values():
        group.sort(key=lambda r: parse_timestamp(r.get("eventTimestamp")), reverse=True)
        final = [r for r in group if _value(r.get("status")).lower() in _TERMINAL]
        chosen.append(final[0] if final else group[0])
    return chosen


class AzureProvider(Provider):
    name = "azure"
    label = "Azure"
    max_days = 90  # Activity Log retention

    def __init__(
        self,
        subscription: Optional[str] = None,
        http: Callable[..., Dict[str, Any]] = _http.request_json,
        cli: Callable[..., str] = _http.run_cli,
        env: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.subscription = subscription
        self._http = http
        self._cli = cli
        self._env = os.environ if env is None else env

    def _credentials(self, subscription: Optional[str]) -> Tuple[str, str]:
        """Return an ARM access token and the subscription to search."""
        try:
            token = _http.clean_token(self._env.get(TOKEN_ENV))
        except _http.BadToken:
            # Never quote the value: it is a credential.
            raise WhodidError(
                "The access token in {} contains spaces or control characters, so it cannot be used.".format(TOKEN_ENV)
            ) from None
        if token:
            subscription = subscription or self._env.get(SUBSCRIPTION_ENV)
            if not subscription:
                raise WhodidError(
                    "No Azure subscription given.\n"
                    "Pass --subscription or set {}.".format(SUBSCRIPTION_ENV)
                )
            return token, subscription

        command = [
            "az", "account", "get-access-token",
            "--resource", ARM + "/",
            "--output", "json",
        ]
        if subscription:
            command += ["--subscription", subscription]
        try:
            payload = json.loads(self._cli(command))
        except _http.CliNotFound as error:
            raise WhodidError(
                "Azure support needs the Azure CLI (`az`), which was not found.\n"
                "Install it and run `az login`, or set {} and {}.".format(TOKEN_ENV, SUBSCRIPTION_ENV)
            ) from error
        except _http.CliFailed as error:
            raise WhodidError(
                "Could not get an Azure access token.\n"
                "Run `az login` and try again.\naz said: {}".format(clip(str(error), 300))
            ) from error
        except ValueError as error:
            raise WhodidError("Could not read the access token returned by `az`.") from error
        if not isinstance(payload, dict):
            raise WhodidError("Could not read the access token returned by `az`.")

        try:
            token = _http.clean_token(payload.get("accessToken"))
        except _http.BadToken:
            raise WhodidError("Could not read the access token returned by `az`.") from None
        # `az` accepts a subscription name but the API needs the id, which `az` returns.
        subscription = str(payload.get("subscription") or "") or subscription or ""
        if not token:
            raise WhodidError("`az` returned no access token. Run `az login` and try again.")
        if not subscription:
            raise WhodidError(
                "No Azure subscription selected.\n"
                "Pass --subscription or run `az account set --subscription <id>`."
            )
        return token, subscription

    def _explain(self, error: Exception, subscription: str) -> str:
        if isinstance(error, _http.NetworkError):
            return "Could not reach Azure Resource Manager.\nCheck your network connection. ({})".format(error)
        if isinstance(error, _http.HttpError):
            said = "\nAzure said: {}".format(clip(error.message, 300)) if error.message else ""
            if error.status == 401:
                return "Azure rejected the access token.\nRun `az login` and try again." + said
            if error.status == 403:
                return (
                    "Access denied: reading the Activity Log of subscription {} needs the "
                    "Microsoft.Insights/eventtypes/values/read permission.\n"
                    "The built-in Reader and Monitoring Reader roles include it.{}"
                ).format(subscription, said)
            if error.status == 404:
                return "Subscription {} was not found for this account.\nCheck --subscription.{}".format(
                    subscription, said
                )
            if error.status == 429:
                return "Azure is throttling requests. Wait a moment and try again."
            return "Azure returned an error (HTTP {}).{}".format(error.status, said)
        # The exception text is not echoed: it can quote the request, token included.
        return "Unexpected error ({}) while calling Azure Resource Manager.".format(type(error).__name__)

    def search(self, query: Query) -> SearchOutcome:
        id_subscription, group = parse_resource(query.resource)
        if (
            self.subscription
            and id_subscription
            and self.subscription.lower() != id_subscription.lower()
            and _GUID.match(self.subscription)
        ):
            raise WhodidError(
                "--subscription {} does not match the subscription in the resource id ({}).".format(
                    self.subscription, id_subscription
                )
            )
        token, subscription = self._credentials(id_subscription or self.subscription)

        # Azure requires the whole range to fall inside its 90-day retention;
        # a start exactly 90 days back can already be outside it when the
        # request arrives, so stay a few minutes clear of the edge.
        earliest = query.end - timedelta(days=self.max_days) + timedelta(minutes=5)
        clauses = [
            "eventTimestamp ge '{}'".format(format_timestamp(max(query.start, earliest))),
            "eventTimestamp le '{}'".format(format_timestamp(query.end)),
        ]
        scope = "subscription {}".format(subscription)
        if group and _SAFE_GROUP.match(group):
            clauses.append("resourceGroupName eq '{}'".format(group))
            scope += ", resource group {}".format(group)
        url = "{}/subscriptions/{}/providers/Microsoft.Insights/eventtypes/management/values?api-version={}&$filter={}".format(
            ARM, quote(subscription, safe=""), API_VERSION, quote(" and ".join(clauses), safe="")
        )

        warnings: List[str] = []
        if query.include_read_only:
            warnings.append(
                "The Azure Activity Log does not record read (GET) requests, "
                "so --include-read-only has no effect."
            )
        records: List[Mapping[str, Any]] = []
        pages = 0
        next_url: Optional[str] = url
        while next_url:
            if pages >= MAX_PAGES:
                warnings.append(
                    "Stopped after {} pages of Activity Log; some events were not read. "
                    "Narrow the search with --days or a full resource id.".format(MAX_PAGES)
                )
                break
            try:
                payload = self._http("GET", next_url, token)
            except Exception as error:
                raise WhodidError(self._explain(error, subscription)) from error
            pages += 1
            page = payload.get("value")
            for record in page if isinstance(page, list) else []:
                if not isinstance(record, dict):
                    continue
                if _value(record.get("category")).lower() not in ("", "administrative"):
                    continue
                if resource_matches(str(record.get("resourceId") or ""), query.resource):
                    records.append(record)
            next_link = payload.get("nextLink")
            next_url = None
            if next_link:
                if isinstance(next_link, str) and _trusted_next_link(next_link):
                    next_url = next_link
                else:
                    # The access token travels with the request, so an
                    # unexpected host is never followed. Say so: stopping
                    # silently would hide older events.
                    warnings.append(
                        "Azure returned a next-page link that does not point at {}; "
                        "some events were not read.".format(ARM_HOST)
                    )

        result = LookupResult()
        changes = sorted(
            (parse_record(record) for record in collapse_operations(records)),
            key=lambda change: change.time,
            reverse=True,
        )
        # A full resource id names one resource. A bare name or a partial
        # path can belong to several, so the table says which one matched.
        by_name = not query.resource.startswith("/")
        for change in changes:
            change.by_name = by_name
            result.add(change, query.include_read_only, query.include_failed)
            if result.full(query.limit):
                break

        hints = ["the name is spelled as it appears in the Azure resource id"]
        if not query.resource.startswith("/"):
            hints.append("pass the full resource id (/subscriptions/...) for an exact match")
        hints.append("the resource may be in another subscription: try --subscription")
        hints.append(
            "the Activity Log keeps {} days, records changes only, and can lag by a few minutes".format(
                self.max_days
            )
        )
        return SearchOutcome(result, scope, warnings, hints)
