"""Work out who made a CloudTrail call and what tool they used.

Everything here is pure: it takes the ``userIdentity`` and ``userAgent``
fields of a CloudTrail record and returns plain strings.
"""

from __future__ import annotations

import re
from typing import Any, Mapping, Optional

from whodid.tools import Caller, clip, detect_iac_tool, version_suffix

# Friendly names for services that commonly act on a user's behalf.
_SERVICE_LABELS = {
    "cloudformation.amazonaws.com": "CloudFormation",
    "autoscaling.amazonaws.com": "Auto Scaling",
    "elasticloadbalancing.amazonaws.com": "Elastic Load Balancing",
    "eks.amazonaws.com": "EKS",
    "ecs.amazonaws.com": "ECS",
    "lambda.amazonaws.com": "Lambda",
    "ssm.amazonaws.com": "Systems Manager",
    "backup.amazonaws.com": "AWS Backup",
    "config.amazonaws.com": "AWS Config",
    "elasticbeanstalk.amazonaws.com": "Elastic Beanstalk",
    "servicecatalog.amazonaws.com": "Service Catalog",
    "sso.amazonaws.com": "IAM Identity Center",
}

_CONSOLE_UA = re.compile(
    r"(^console\.|^signin\.|console\.amazonaws\.com|console\.aws\.amazon\.com|Console/|\bS3Console\b)",
    re.IGNORECASE,
)

_SDKS = [
    (re.compile(r"Boto3/(\S+)"), "boto3"),
    (re.compile(r"aws-sdk-go-v2/(\S+)"), "Go"),
    (re.compile(r"aws-sdk-go/(\S+)"), "Go"),
    (re.compile(r"aws-sdk-java/(\S+)"), "Java"),
    (re.compile(r"aws-sdk-(?:js|nodejs)/(\S+)"), "JavaScript"),
    (re.compile(r"aws-sdk-ruby\d*/(\S+)"), "Ruby"),
    (re.compile(r"aws-sdk-php/(\S+)"), "PHP"),
    (re.compile(r"aws-sdk-(?:dotnet|net)[\w-]*/(\S+)", re.IGNORECASE), ".NET"),
    (re.compile(r"aws-sdk-rust/(\S+)"), "Rust"),
    (re.compile(r"aws-sdk-cpp/(\S+)"), "C++"),
    (re.compile(r"aws-sdk-kotlin/(\S+)"), "Kotlin"),
    (re.compile(r"aws-sdk-swift/(\S+)"), "Swift"),
    (re.compile(r"Botocore/(\S+)"), "botocore"),
    (re.compile(r"aws-sdk-", re.IGNORECASE), "AWS SDK"),
]

_CLI_UA = re.compile(r"aws-cli/(\S+)")
_POWERSHELL_UA = re.compile(r"(AWSPowerShell|AWS\.Tools)", re.IGNORECASE)
_SSO_ROLE = re.compile(r"^AWSReservedSSO_(?P<permission_set>.+)_[0-9a-f]{16}$")


def is_true(value: Any) -> bool:
    return value is True or str(value).lower() == "true"


def _service_caller(service: str) -> Caller:
    if service == "cloudformation.amazonaws.com":
        return Caller("cloudformation", "CloudFormation")
    label = _SERVICE_LABELS.get(service, service)
    return Caller("aws-service", "AWS service ({})".format(label))


def classify_caller(
    identity: Optional[Mapping[str, Any]],
    user_agent: Optional[str],
    session_from_console: Any = None,
) -> Caller:
    """Classify a call as console, Terraform, AWS CLI, SDK, AWS service, ...

    The order matters: Terraform's user agent also contains ``aws-sdk-go``
    and the AWS CLI's also contains ``botocore``, so the specific tools are
    tested before the generic SDK patterns.
    """
    identity = identity or {}
    ua = user_agent.strip() if isinstance(user_agent, str) else ""

    if ua and _CONSOLE_UA.search(ua):
        return Caller("console", "Console")

    invoked_by = identity.get("invokedBy")
    if isinstance(invoked_by, str) and invoked_by.endswith(".amazonaws.com"):
        return _service_caller(invoked_by)
    if ua.endswith(".amazonaws.com") and " " not in ua:
        return _service_caller(ua)
    if identity.get("type") == "AWSService":
        return _service_caller(str(invoked_by or ua or "unknown"))

    tool = detect_iac_tool(ua)
    if tool:
        return tool

    match = _CLI_UA.search(ua)
    if match:
        label = "AWS CLI " + match.group(1)
        if "CloudShell" in ua:
            label += " (CloudShell)"
        return Caller("cli", label)

    if _POWERSHELL_UA.search(ua):
        return Caller("powershell", "AWS Tools for PowerShell")

    # Many service consoles call the API from AWS's own servers with an SDK
    # user agent ("aws-internal/3 aws-sdk-java/..."). With console session
    # credentials that is a console action, not somebody's Java program.
    if is_true(session_from_console) and "aws-internal" in ua.lower():
        return Caller("console", "Console")

    for pattern, label in _SDKS:
        match = pattern.search(ua)
        if match:
            return Caller("sdk", "SDK ({}{})".format(label, version_suffix(match)))

    if is_true(session_from_console) or ua.startswith("Mozilla/"):
        return Caller("console", "Console")

    # CloudTrail records calls made from inside AWS as "AWS Internal" or "AWS Internal/<n>".
    if ua.startswith("AWS Internal"):
        return Caller("aws-service", "AWS internal")

    if ua:
        return Caller("unknown", "Unknown ({})".format(clip(ua, 40)))
    return Caller("unknown", "Unknown")


def _arn_resource(arn: str) -> str:
    """Return the part of an ARN after the account id."""
    parts = arn.split(":", 5)
    return parts[5] if len(parts) == 6 else arn


def describe_identity(
    identity: Optional[Mapping[str, Any]], fallback_username: Optional[str] = None
) -> str:
    """Turn a CloudTrail ``userIdentity`` block into a short human name."""
    identity = identity or {}
    kind = identity.get("type")
    arn = str(identity.get("arn") or "")

    if kind == "Root":
        return "root"

    if kind == "IAMUser":
        name = identity.get("userName") or _arn_resource(arn).split("/")[-1]
        return str(name or fallback_username or "unknown IAM user")

    if kind == "AssumedRole":
        context = identity.get("sessionContext")
        issuer = context.get("sessionIssuer") if isinstance(context, dict) else None
        role = str(issuer.get("userName") or "") if isinstance(issuer, dict) else ""
        session = ""
        resource = _arn_resource(arn)
        if resource.startswith("assumed-role/"):
            pieces = resource.split("/")
            role = role or (pieces[1] if len(pieces) > 1 else "")
            session = "/".join(pieces[2:])
        if not session:
            principal = str(identity.get("principalId") or "")
            session = principal.split(":", 1)[1] if ":" in principal else ""
        sso = _SSO_ROLE.match(role)
        if sso and session:
            return "{} (SSO {})".format(session, sso.group("permission_set"))
        if role and session:
            return "{}/{}".format(role, session)
        return str(role or session or fallback_username or "unknown role")

    if kind == "FederatedUser":
        return _arn_resource(arn).split("/")[-1] or str(fallback_username or "federated user")

    if kind == "AWSService":
        return str(identity.get("invokedBy") or fallback_username or "AWS service")

    if kind == "AWSAccount":
        account = identity.get("accountId") or "unknown"
        return "account {}".format(account)

    for key in ("userName", "principalId"):
        if identity.get(key):
            return str(identity[key])
    return str(fallback_username or "unknown")
