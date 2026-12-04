"""Cloud back ends, and how whodid picks one.

Each back end is imported only when it is used, so a missing optional
dependency (boto3 for AWS) never breaks the other clouds.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, Optional

from whodid.providers.base import Provider, WhodidError

PROVIDER_NAMES = ("aws", "azure", "gcp")
# Display names, used in messages before a provider object exists.
LABELS = {"aws": "AWS", "azure": "Azure", "gcp": "Google Cloud"}
DEFAULT_PROVIDER = "aws"
PROVIDER_ENV = "WHODID_PROVIDER"

# Ids AWS generates, such as sg-0abc1234 or i-0123456789abcdef0.
_AWS_ID = re.compile(
    r"^(?:i|sg|sgr|vpc|subnet|vol|snap|ami|eni|rtb|igw|nat|eipalloc|eipassoc|acl|lt|"
    r"tgw|pcx|vpce|dopt|cgw|vgw|vpn|fs)-[0-9a-f]{8,17}$"
)


def is_aws_id(text: str) -> bool:
    """True for an id AWS generated, which names exactly one resource."""
    return bool(_AWS_ID.match(text.strip()))


def detect_provider(resource: str) -> Optional[str]:
    """Guess the cloud from the shape of a resource identifier.

    Returns None for a plain name, which could belong to any cloud.
    """
    text = resource.strip()
    lowered = text.lower()
    if lowered.startswith("arn:"):
        return "aws"
    if lowered.startswith("/subscriptions/"):
        return "azure"
    if lowered.startswith(("//", "https://")) and ".googleapis.com/" in lowered:
        return "gcp"
    if lowered.startswith("projects/"):
        return "gcp"
    if _AWS_ID.match(text):
        return "aws"
    return None


def _aws(args: Any) -> Provider:
    from whodid.providers.aws import AwsProvider

    return AwsProvider(region=args.region, profile=args.profile, all_regions=args.all_regions)


def _azure(args: Any) -> Provider:
    from whodid.providers.azure import AzureProvider

    return AzureProvider(subscription=args.subscription)


def _gcp(args: Any) -> Provider:
    from whodid.providers.gcp import GcpProvider

    return GcpProvider(project=args.project)


# name -> function that builds the provider from the parsed command line.
FACTORIES: Dict[str, Callable[[Any], Provider]] = {"aws": _aws, "azure": _azure, "gcp": _gcp}

__all__ = [
    "DEFAULT_PROVIDER",
    "FACTORIES",
    "LABELS",
    "PROVIDER_ENV",
    "PROVIDER_NAMES",
    "Provider",
    "WhodidError",
    "detect_provider",
    "is_aws_id",
]
