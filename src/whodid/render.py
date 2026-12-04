"""Turn a list of changes into a text table or JSON."""

from __future__ import annotations

import json
from datetime import timezone
from typing import List, Sequence

from whodid.model import Change
from whodid.tools import clip, printable

_MAX_WHO = 48
_MAX_HOW = 40
_MAX_RESOURCE = 72


def _event_cell(change: Change) -> str:
    if change.error_code:
        return "{} (failed: {})".format(change.event_name, change.error_code)
    return change.event_name


def render_table(
    changes: Sequence[Change],
    show_region: bool = False,
    local_time: bool = False,
    show_resource: bool = False,
) -> str:
    """One line per change, newest first, columns padded to fit.

    ``show_resource`` adds a RESOURCE column; the caller turns it on when
    the events belong to more than one resource, so that a search by name
    never presents another resource's changes as this one's.
    """
    when_header = "WHEN (local)" if local_time else "WHEN (UTC)"
    headers = [when_header, "WHO", "EVENT"]
    if show_resource:
        headers.append("RESOURCE")
    headers.append("HOW")
    if show_region:
        headers.append("REGION")

    rows: List[List[str]] = []
    for change in changes:
        moment = change.time.astimezone() if local_time else change.time.astimezone(timezone.utc)
        row = [
            moment.strftime("%Y-%m-%d %H:%M"),
            clip(change.who, _MAX_WHO),
            _event_cell(change),
        ]
        if show_resource:
            row.append(clip(change.target or "-", _MAX_RESOURCE))
        row.append(clip(change.how_label, _MAX_HOW))
        if show_region:
            row.append(change.region or "-")
        rows.append([printable(str(cell)) for cell in row])

    widths = [max([len(headers[i])] + [len(r[i]) for r in rows]) for i in range(len(headers))]

    def line(cells: Sequence[str]) -> str:
        return "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(cells)).rstrip()

    return "\n".join([line(headers)] + [line(row) for row in rows])


def render_json(changes: Sequence[Change]) -> str:
    return json.dumps([change.to_dict() for change in changes], indent=2)
