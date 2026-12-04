"""Google Cloud back end: Cloud Audit Logs, read through the Logging API.

Admin Activity and System Event audit logs are always on and kept for 400
days. Data Access logs (reads, and writes to user data) are off by default
for most services and kept 30 days by default; they are searched only with
``--include-read-only``.
"""

from __future__ import annotations

import os
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from whodid.model import Change, LookupResult, format_timestamp, parse_timestamp, path_segment_match
from whodid.providers import _http
from whodid.providers.base import Provider, Query, SearchOutcome, WhodidError
from whodid.tools import Caller, clip, detect_iac_tool

ENDPOINT = "https://logging.googleapis.com/v2/entries:list"
# entries.list allows 60 requests a minute per project, so pages are as
# large as the API permits to keep the request count down.
PAGE_SIZE = 1000
MAX_PAGES = 50

TOKEN_ENV = "WHODID_GCP_TOKEN"
PROJECT_ENVS = ("GOOGLE_CLOUD_PROJECT", "CLOUDSDK_CORE_PROJECT")

_ACTIVITY = "cloudaudit.googleapis.com/activity"
_SYSTEM = "cloudaudit.googleapis.com/system_event"
_DATA_ACCESS = "cloudaudit.googleapis.com/data_access"

# google.rpc.Code values that show up in audit log statuses.
_RPC_CODES = {
    1: "CANCELLED",
    2: "UNKNOWN",
    3: "INVALID_ARGUMENT",
    4: "DEADLINE_EXCEEDED",
    5: "NOT_FOUND",
    6: "ALREADY_EXISTS",
    7: "PERMISSION_DENIED",
    8: "RESOURCE_EXHAUSTED",
    9: "FAILED_PRECONDITION",
    10: "ABORTED",
    11: "OUT_OF_RANGE",
    12: "UNIMPLEMENTED",
    13: "INTERNAL",
    14: "UNAVAILABLE",
    15: "DATA_LOSS",
    16: "UNAUTHENTICATED",
}

_GCLOUD_UA = re.compile(r"gcloud/(\S+)")
# Client libraries, by the tokens they put in the user agent. Versions are
# left out of the label: some tokens carry the runtime version and others
# the library version, and mixing them would mislead.
_SDKS = [
    (re.compile(r"\b(?:gl-python|gcloud-python|google-api-python-client|grpc-python)", re.IGNORECASE), "Python"),
    (re.compile(r"\b(?:gl-go|gcloud-golang|google-api-go-client|grpc-go)", re.IGNORECASE), "Go"),
    (re.compile(r"\b(?:gl-java|gcloud-java|google-api-java-client|grpc-java)", re.IGNORECASE), "Java"),
    (re.compile(r"\b(?:gl-node|gcloud-node|google-api-nodejs-client|grpc-node)", re.IGNORECASE), "Node.js"),
    (re.compile(r"\b(?:gl-dotnet|google-api-dotnet-client|grpc-dotnet|grpc-csharp)", re.IGNORECASE), ".NET"),
    (re.compile(r"\b(?:gl-ruby|google-api-ruby-client|grpc-ruby)", re.IGNORECASE), "Ruby"),
    (re.compile(r"\b(?:gl-php|google-api-php-client|grpc-php)", re.IGNORECASE), "PHP"),
]
_RESOURCE_HOST = re.compile(r"^//[^/]+/")
# Path segments that hold other resources. Their ids are not resource names.
_CONTAINERS = {
    "projects",
    "folders",
    "organizations",
    "billingaccounts",
    "zones",
    "regions",
    "locations",
    "namespaces",
}
# Kubernetes resource names start with an API group and version: apps/v1/...
_API_VERSION = re.compile(r"^v\d+(?:(?:alpha|beta)\d+)?$")
# Placeholders Google uses where a project id would go.
_PROJECT_WILDCARDS = ("_", "-")
_SYSTEM_PRINCIPAL = "system@google.com"
_READ_PERMISSIONS = ("ADMIN_READ", "DATA_READ")
_READ_VERBS = ("get", "list", "search", "query", "read", "lookup", "check", "test", "aggregated")


def parse_resource(resource: str) -> Tuple[Optional[str], str]:
    """Return (project, path) for what the user typed.

    Accepts a full resource name (``//compute.googleapis.com/projects/p/...``),
    a self link (``https://www.googleapis.com/compute/v1/projects/p/...``),
    a relative name (``projects/p/zones/z/instances/vm``) or a bare name.
    """
    text = resource.strip()
    if text.lower().startswith("https://"):
        marker = text.find("/projects/")
        path = text[marker:] if marker >= 0 else urlsplit(text).path
    else:
        path = _RESOURCE_HOST.sub("", text)
    path = path.strip("/")
    parts = path.split("/")
    project = None
    if len(parts) >= 2 and parts[0] == "projects" and parts[1] not in _PROJECT_WILDCARDS:
        project = parts[1]
    return project, path


def resource_names(resource_name: str) -> List[str]:
    """The resource ids in a Google resource name, without their containers.

    ``projects/p/zones/z/instances/vm/disks/d`` gives ``["vm", "d"]``. The
    project and location are not names: a project called ``shop`` must not
    make every resource inside it match a search for ``shop``. A name that
    ends on a container, such as ``projects/p``, is that container.
    """
    parts = [part for part in resource_name.strip("/").split("/") if part]
    names = []
    index = 0
    if len(parts) > 2 and _API_VERSION.match(parts[1]) and parts[0].lower() not in _CONTAINERS:
        index = 2  # skip the Kubernetes "<group>/<version>" prefix
    while index < len(parts):
        if parts[index] == "global":  # a location with no id of its own
            index += 1
            continue
        if index + 1 >= len(parts):
            break
        collection, identifier = parts[index], parts[index + 1]
        if collection.lower() not in _CONTAINERS or index + 2 >= len(parts):
            names.append(identifier)
        index += 2
    return names


def resource_matches(resource_name: str, wanted: str) -> bool:
    """Does an entry's ``resourceName`` refer to what the user asked about?

    A bare name matches resources with exactly that id, and their children.
    A path such as ``instances/my-vm`` matches whole segments.
    """
    wanted = wanted.strip("/")
    if "/" in wanted:
        return path_segment_match(resource_name, wanted)
    return bool(wanted) and wanted.lower() in (name.lower() for name in resource_names(resource_name))


def short_target(resource_name: str) -> Optional[str]:
    """A compact label: the resource name without its ``projects/<id>/`` prefix."""
    parts = resource_name.strip("/").split("/")
    if len(parts) > 2 and parts[0] == "projects":
        return "/".join(parts[2:])
    return resource_name or None


def _quote(value: str) -> str:
    """Quote a string for the Logging query language."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def build_filter(path: str, query: Query) -> str:
    logs = [_ACTIVITY, _SYSTEM]
    if query.include_read_only:
        logs.append(_DATA_ACCESS)
    log_clause = " OR ".join("log_id({})".format(_quote(log)) for log in logs)
    return " AND ".join(
        [
            "({})".format(log_clause),
            "timestamp>={}".format(_quote(format_timestamp(query.start))),
            "timestamp<={}".format(_quote(format_timestamp(query.end))),
            # ":" is a substring match; exact segment matching is done client-side.
            "protoPayload.resourceName:{}".format(_quote(path)),
        ]
    )


def classify_user_agent(user_agent: Optional[str]) -> Caller:
    ua = user_agent.strip() if isinstance(user_agent, str) else ""
    tool = detect_iac_tool(ua)
    if tool:
        return tool
    match = _GCLOUD_UA.search(ua)
    if match:
        return Caller("cli", "gcloud CLI " + match.group(1).rstrip(",;)"))
    if "google-cloud-sdk" in ua:
        return Caller("cli", "gcloud CLI")
    for pattern, label in _SDKS:
        if pattern.search(ua):
            return Caller("sdk", "SDK ({})".format(label))
    if ua.startswith("Mozilla/"):
        return Caller("console", "Console")
    if ua:
        return Caller("unknown", "Unknown ({})".format(clip(ua, 40)))
    return Caller("unknown", "Unknown")


def _status_error(payload: Mapping[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    status = payload.get("status")
    if not isinstance(status, dict):
        return None, None
    code = status.get("code") or 0
    try:
        code = int(code)
    except (TypeError, ValueError):
        code = 2
    if code == 0:
        return None, None
    message = clip(str(status.get("message") or ""), 300) or None
    return _RPC_CODES.get(code, "ERROR_{}".format(code)), message


def _is_read(payload: Mapping[str, Any], log_name: str) -> bool:
    """Is this a read?

    Only Data Access logs hold reads, and they hold data writes as well.
    Admin Activity and System Event logs record changes only, whatever
    permissions the call happened to check.
    """
    if not log_name.endswith("data_access"):
        return False
    checks = payload.get("authorizationInfo")
    kinds = [
        info.get("permissionType")
        for info in (checks if isinstance(checks, list) else [])
        if isinstance(info, dict) and info.get("permissionType")
    ]
    if kinds:
        return all(kind in _READ_PERMISSIONS for kind in kinds)
    verb = str(payload.get("methodName") or "").rsplit(".", 1)[-1].lower()
    return verb.startswith(_READ_VERBS)


def _delegator(auth: Mapping[str, Any]) -> Optional[str]:
    """Who impersonated the service account, when the log says."""
    chain = auth.get("serviceAccountDelegationInfo")
    if not isinstance(chain, list) or not chain or not isinstance(chain[0], dict):
        return None
    first = chain[0]
    for key in ("firstPartyPrincipal", "thirdPartyPrincipal"):
        principal = first.get(key)
        if isinstance(principal, dict) and principal.get("principalEmail"):
            return str(principal["principalEmail"])
    return str(first["principalSubject"]) if first.get("principalSubject") else None


def parse_entry(entry: Mapping[str, Any]) -> Change:
    """Convert one audit ``LogEntry`` into a :class:`Change`."""
    payload = entry.get("protoPayload")
    if not isinstance(payload, dict):
        payload = {}
    auth = payload.get("authenticationInfo")
    if not isinstance(auth, dict):
        auth = {}
    metadata = payload.get("requestMetadata")
    if not isinstance(metadata, dict):
        metadata = {}
    resource = entry.get("resource")
    if not isinstance(resource, dict):
        resource = {}
    labels = resource.get("labels")
    if not isinstance(labels, dict):
        labels = {}

    log_name = str(entry.get("logName") or "")
    is_system = log_name.endswith("system_event")
    user_agent = metadata.get("callerSuppliedUserAgent")
    if not isinstance(user_agent, str):
        user_agent = None
    principal = str(auth.get("principalEmail") or auth.get("principalSubject") or "")

    # System events carry the principal system@google.com, so the log name
    # is checked before the principal.
    if is_system or principal == _SYSTEM_PRINCIPAL:
        who, identity_type = "Google Cloud", "system"
        how = Caller("cloud-service", "Google system event")
    elif principal:
        who = principal
        identity_type = "service-account" if principal.endswith(".gserviceaccount.com") else "user"
        delegator = _delegator(auth)
        if delegator and delegator != principal:
            who = "{} (via {})".format(principal, delegator)
        how = classify_user_agent(user_agent)
    else:
        who, identity_type = "unknown", "unknown"
        how = classify_user_agent(user_agent)

    error_code, error_message = _status_error(payload)
    return Change(
        provider="gcp",
        event_id=str(entry.get("insertId") or ""),
        time=parse_timestamp(entry.get("timestamp")),
        who=who,
        identity_type=identity_type,
        event_name=str(payload.get("methodName") or "?"),
        event_source=payload.get("serviceName"),
        how=how.kind,
        how_label=how.label,
        user_agent=user_agent,
        region=labels.get("zone") or labels.get("region") or labels.get("location"),
        source_ip=metadata.get("callerIp"),
        read_only=_is_read(payload, log_name),
        error_code=error_code,
        error_message=error_message,
        resources=[{"type": resource.get("type"), "name": payload.get("resourceName")}],
        target=short_target(str(payload.get("resourceName") or "")),
        request=payload.get("request"),
    )


def merge_operations(entries: List[Mapping[str, Any]], keep_orphans: bool = True) -> List[Change]:
    """Fold the start and end records of a long-running operation into one.

    An operation's opening record carries the caller and the request, and
    its closing record carries the final status. The opening record is
    kept and takes its error, if any, from the closing one. Closing
    records are collected first, so the order the two arrive in (they can
    share a timestamp) does not matter.
    """
    closing: Dict[str, Change] = {}
    changes: List[Change] = []
    opened = set()
    parsed = []

    for entry in entries:
        change = parse_entry(entry)
        operation = entry.get("operation")
        if not isinstance(operation, dict) or not operation.get("id"):
            operation = {}
        operation_id = str(operation.get("id") or "")
        is_first = bool(operation.get("first"))
        is_last = bool(operation.get("last"))
        if operation_id and is_last and not is_first:
            closing.setdefault(operation_id, change)
            continue
        parsed.append((change, operation_id, is_first))

    for change, operation_id, is_first in parsed:
        if not operation_id:
            changes.append(change)
            continue
        if is_first:
            opened.add(operation_id)
            final = closing.get(operation_id)
            if final is not None and final.error_code and not change.error_code:
                change.error_code = final.error_code
                change.error_message = final.error_message
        changes.append(change)

    # A closing record whose opening record is outside the window still
    # tells us a change happened; keep it instead of dropping it silently.
    # While older pages remain unread the opening record may still turn up,
    # so the caller leaves these out until the search is complete.
    if keep_orphans:
        for operation_id, change in closing.items():
            if operation_id not in opened:
                changes.append(change)
    changes.sort(key=lambda change: change.time, reverse=True)
    return changes


class GcpProvider(Provider):
    name = "gcp"
    label = "Google Cloud"
    max_days = 400  # Admin Activity audit log retention

    def __init__(
        self,
        project: Optional[str] = None,
        http: Callable[..., Dict[str, Any]] = _http.request_json,
        cli: Callable[..., str] = _http.run_cli,
        env: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.project = project
        self._http = http
        self._cli = cli
        self._env = os.environ if env is None else env

    def _gcloud(self, arguments: List[str]) -> str:
        try:
            return self._cli(["gcloud"] + arguments).strip()
        except _http.CliNotFound as error:
            raise WhodidError(
                "Google Cloud support needs the gcloud CLI, which was not found.\n"
                "Install it and run `gcloud auth login`, or set {} and pass --project.".format(TOKEN_ENV)
            ) from error
        except _http.CliFailed as error:
            raise WhodidError(
                "gcloud could not provide credentials.\n"
                "Run `gcloud auth login` and try again.\ngcloud said: {}".format(clip(str(error), 300))
            ) from error

    def _project(self, from_resource: Optional[str]) -> str:
        project = self.project or from_resource
        if not project:
            for name in PROJECT_ENVS:
                project = self._env.get(name)
                if project:
                    break
        from_token_env = bool((self._env.get(TOKEN_ENV) or "").strip())
        if not project and not from_token_env:
            project = self._gcloud(["config", "get-value", "project"])
        if not project or project == "(unset)":
            advice = (
                "Pass --project or set {}.".format(PROJECT_ENVS[0])
                if from_token_env
                else "Pass --project or run `gcloud config set project <id>`."
            )
            raise WhodidError("No Google Cloud project given.\n" + advice)
        return project

    def _token(self) -> str:
        source = TOKEN_ENV
        try:
            token = _http.clean_token(self._env.get(TOKEN_ENV))
            if not token:
                source = "gcloud"
                token = _http.clean_token(self._gcloud(["auth", "print-access-token"]))
        except _http.BadToken:
            # Never quote the value: it is a credential.
            raise WhodidError(
                "The access token from {} contains spaces or control characters, so it cannot be used.".format(source)
            ) from None
        if not token:
            raise WhodidError("gcloud returned no access token. Run `gcloud auth login` and try again.")
        return token

    def _explain(self, error: Exception, project: str) -> str:
        if isinstance(error, _http.NetworkError):
            return "Could not reach the Cloud Logging API.\nCheck your network connection. ({})".format(error)
        if isinstance(error, _http.HttpError):
            said = "\nGoogle said: {}".format(clip(error.message, 300)) if error.message else ""
            if error.status == 401:
                return "Google rejected the access token.\nRun `gcloud auth login` and try again." + said
            if error.status == 403:
                return (
                    "Access denied: reading audit logs in project {} needs the "
                    "logging.logEntries.list permission.\n"
                    "The Logs Viewer role (roles/logging.viewer) includes it; Data Access logs "
                    "also need roles/logging.privateLogViewer.{}"
                ).format(project, said)
            if error.status == 404:
                return "Project {} was not found.\nCheck --project.{}".format(project, said)
            if error.status == 429:
                return "The Cloud Logging API is throttling requests. Wait a moment and try again."
            return "The Cloud Logging API returned an error (HTTP {}).{}".format(error.status, said)
        # The exception text is not echoed: it can quote the request, token included.
        return "Unexpected error ({}) while calling the Cloud Logging API.".format(type(error).__name__)

    @staticmethod
    def _collect(entries: List[Mapping[str, Any]], query: Query, complete: bool) -> LookupResult:
        result = LookupResult()
        for change in merge_operations(entries, keep_orphans=complete):
            result.add(change, query.include_read_only, query.include_failed)
            if result.full(query.limit):
                break
        return result

    def search(self, query: Query) -> SearchOutcome:
        resource_project, path = parse_resource(query.resource)
        if not path:
            raise WhodidError("'{}' does not name a resource.".format(query.resource))
        # A full path names one resource. A bare name or a partial path can
        # belong to several, so the table says which one matched.
        by_name = not path.lower().startswith("projects/")
        project = self._project(resource_project)
        token = self._token()

        body: Dict[str, Any] = {
            "resourceNames": ["projects/" + project],
            "filter": build_filter(path, query),
            "orderBy": "timestamp desc",
            "pageSize": PAGE_SIZE,
        }
        warnings: List[str] = []
        entries: List[Mapping[str, Any]] = []
        pages = 0
        complete = True
        while True:
            if pages >= MAX_PAGES:
                warnings.append(
                    "Stopped after {} pages of audit log; older events were not read. "
                    "Narrow the search with --days.".format(MAX_PAGES)
                )
                complete = False
                break
            try:
                payload = self._http("POST", ENDPOINT, token, body)
            except Exception as error:
                raise WhodidError(self._explain(error, project)) from error
            pages += 1
            page = payload.get("entries")
            for entry in page if isinstance(page, list) else []:
                if not isinstance(entry, dict):
                    continue
                proto = entry.get("protoPayload")
                name = str(proto.get("resourceName") or "") if isinstance(proto, dict) else ""
                if resource_matches(name, path):
                    entries.append(entry)
            page_token = payload.get("nextPageToken")
            if not page_token:
                break
            # Stop reading further back once the newest --limit events are in hand.
            if query.limit is not None and self._collect(entries, query, complete=False).full(query.limit):
                complete = False
                break
            body = dict(body, pageToken=page_token)

        result = self._collect(entries, query, complete)
        for change in result.changes:
            change.by_name = by_name

        hints = [
            "the name is spelled as it appears in the resource name, for example instances/my-vm",
            "the resource may be in another project: try --project",
            "Admin Activity logs keep {0} days: try --days {0}".format(self.max_days),
            "Data Access logs (reads and data writes) are searched only with --include-read-only, "
            "where they are enabled",
        ]
        return SearchOutcome(result, "project {}".format(project), warnings, hints)
