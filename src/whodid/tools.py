"""Tool detection shared by the cloud back ends."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class Caller:
    """How a call was made.

    ``kind`` is a stable machine-readable category; ``label`` is what the
    table shows (it may carry a version or a service name).
    """

    kind: str
    label: str


# (pattern, kind, label). The first capture group, when present, is the version.
# These tools put their own name in the user agent on every cloud.
#
# Order matters. Tools built on Terraform's providers keep
# "terraform-provider-..." in their user agent, so they are tested first.
# OpenTofu normally identifies itself as "Terraform/<version>", so most
# OpenTofu runs are reported as Terraform; the pattern is kept for builds
# that do name it.
_IAC_TOOLS = [
    (re.compile(r"OpenTofu/(\S+)"), "opentofu", "OpenTofu"),
    # No version for Pulumi: its user agents carry the provider plugin's
    # version and partner tags, neither of which is the Pulumi version.
    (re.compile(r"pulumi", re.IGNORECASE), "pulumi", "Pulumi"),
    (re.compile(r"terraform-provider-google(?:-beta)?/kcc"), "config-connector", "Config Connector"),
    (re.compile(r"Terraform/(\S+)"), "terraform", "Terraform"),
    (re.compile(r"terraform-provider-"), "terraform", "Terraform"),
    (re.compile(r"Ansible/(\S+)", re.IGNORECASE), "ansible", "Ansible"),
]


def version_suffix(match: "re.Match[str]") -> str:
    if match.re.groups and match.group(1):
        return " " + match.group(1).rstrip(",;)")
    return ""


def detect_iac_tool(user_agent: Optional[str]) -> Optional[Caller]:
    """Return the infrastructure-as-code tool named in a user agent, if any."""
    text = user_agent or ""
    for pattern, kind, label in _IAC_TOOLS:
        match = pattern.search(text)
        if match:
            return Caller(kind, label + version_suffix(match))
    return None


def clip(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 3] + "..."


def printable(text: str) -> str:
    """Replace control characters, which could rewrite the terminal.

    User agents and session names are chosen by the caller, so a value
    from the audit log is never written to a terminal as it stands.
    """
    return "".join(ch if ch.isprintable() else "?" for ch in text)
