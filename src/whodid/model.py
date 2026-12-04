"""The provider-neutral record every cloud back end produces."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional


@dataclass
class Change:
    """One audit-log event, reduced to what a person wants to know."""

    provider: str
    event_id: str
    time: datetime
    who: str
    identity_type: Optional[str]
    event_name: str
    event_source: Optional[str]
    how: str
    how_label: str
    user_agent: Optional[str]
    region: Optional[str]
    source_ip: Optional[str]
    read_only: bool
    error_code: Optional[str]
    error_message: Optional[str]
    resources: List[Dict[str, Optional[str]]] = field(default_factory=list)
    # A short name for the resource this event matched, shown when one
    # search returns events for more than one resource.
    target: Optional[str] = None
    # The request parameters as the audit log recorded them, if it did.
    request: Optional[Any] = None
    # True when the event was found through a name rather than a full id,
    # so another resource with the same name could have produced it. The
    # table then says which resource matched. Not part of the JSON, which
    # always carries ``target`` and ``resources``.
    by_name: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "provider": self.provider,
            "time": self.time.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "who": self.who,
            "identity_type": self.identity_type,
            "event_name": self.event_name,
            "event_source": self.event_source,
            "how": self.how,
            "how_label": self.how_label,
            "user_agent": self.user_agent,
            "region": self.region,
            "source_ip": self.source_ip,
            "read_only": self.read_only,
            "error_code": self.error_code,
            "error_message": self.error_message,
            "resources": self.resources,
            "target": self.target,
            "request": self.request,
            "event_id": self.event_id,
        }


@dataclass
class LookupResult:
    changes: List[Change] = field(default_factory=list)
    hidden_read_only: int = 0
    hidden_failed: int = 0
    # True when a page cap stopped the search before the log was exhausted.
    capped: bool = False

    def merge(self, other: "LookupResult") -> None:
        self.changes.extend(other.changes)
        self.hidden_read_only += other.hidden_read_only
        self.hidden_failed += other.hidden_failed
        self.capped = self.capped or other.capped

    def add(self, change: Change, include_read_only: bool, include_failed: bool) -> bool:
        """Keep ``change`` or count it as hidden. Returns True when kept."""
        if change.read_only and not include_read_only:
            self.hidden_read_only += 1
            return False
        if change.error_code and not include_failed:
            self.hidden_failed += 1
            return False
        self.changes.append(change)
        return True

    def full(self, limit: Optional[int]) -> bool:
        return limit is not None and len(self.changes) >= limit

    def sort(self) -> None:
        self.changes.sort(key=lambda change: change.time, reverse=True)


_TIMESTAMP = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[Tt ](\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|z|[+-]\d{2}:?\d{2})?$"
)
EPOCH = datetime.fromtimestamp(0, tz=timezone.utc)


def parse_timestamp(value: Any) -> datetime:
    """Parse an RFC 3339 timestamp with any number of fractional digits.

    Azure sends seven fractional digits and Google Cloud up to nine, which
    ``datetime.fromisoformat`` rejects on older Pythons. Unparseable input
    returns the Unix epoch so one bad record cannot abort a lookup.
    """
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    match = _TIMESTAMP.match(str(value or "").strip())
    if not match:
        return EPOCH
    date, clock, fraction, zone = match.groups()
    try:
        moment = datetime.strptime(date + "T" + clock, "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return EPOCH
    if fraction:
        moment = moment.replace(microsecond=int(fraction[:6].ljust(6, "0")))
    if not zone or zone in "Zz":
        return moment.replace(tzinfo=timezone.utc)
    sign = 1 if zone[0] == "+" else -1
    digits = zone[1:].replace(":", "")
    offset = timedelta(hours=int(digits[:2]), minutes=int(digits[2:4]))
    try:
        return moment.replace(tzinfo=timezone(sign * offset))
    except ValueError:  # an offset of a day or more is not a timezone
        return EPOCH


def format_timestamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def path_segment_match(path: str, wanted: str) -> bool:
    """True when ``wanted`` appears in ``path`` on ``/`` boundaries.

    ``my-vm`` matches ``.../instances/my-vm`` and ``.../my-vm/disks/d1`` but
    not ``.../instances/my-vm-2``. Comparison ignores case.
    """
    haystack = "/" + path.strip("/").lower() + "/"
    needle = "/" + wanted.strip("/").lower() + "/"
    return needle != "//" and needle in haystack
