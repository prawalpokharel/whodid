"""What every cloud back end has to provide."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional

from whodid.model import LookupResult


class WhodidError(Exception):
    """An error with a message that is ready to show to the user."""


@dataclass
class Query:
    """A provider-neutral lookup request."""

    resource: str
    start: datetime
    end: datetime
    include_read_only: bool = False
    include_failed: bool = False
    limit: Optional[int] = None


@dataclass
class SearchOutcome:
    result: LookupResult
    # Where the search ran, for the header line: "us-east-1", "project my-app".
    scope: str
    warnings: List[str] = field(default_factory=list)
    # Suggestions printed when nothing was found.
    hints: List[str] = field(default_factory=list)
    # True when results span several regions and the table should say which.
    show_region: bool = False


class Provider:
    """One cloud's audit log.

    A back end sets ``name``, ``label`` and ``max_days`` and implements
    :meth:`search`. It must raise :class:`WhodidError` for anything the
    user can act on (no credentials, access denied, unreachable API).
    """

    name = ""
    label = ""
    # How far back this cloud's audit log can be searched.
    max_days = 90

    def search(self, query: Query) -> SearchOutcome:
        raise NotImplementedError
