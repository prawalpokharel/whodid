"""Small helpers for the back ends that talk plain HTTPS.

Azure and Google Cloud are reached with the standard library only: an
access token comes from the vendor's own CLI (``az`` or ``gcloud``), and
requests go through ``urllib``. This keeps whodid free of heavy SDKs.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import urllib.error
import urllib.request
from typing import Any, Dict, Optional, Sequence


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: urllib would resend the bearer token to the new host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


# Looked up at call time so the test suite can replace them and guarantee
# that no test starts a real CLI or opens a real connection.
_run = subprocess.run
_urlopen = urllib.request.build_opener(_NoRedirect).open


class CliNotFound(Exception):
    """The vendor CLI is not installed or not on PATH."""


class CliFailed(Exception):
    """The vendor CLI ran but returned an error."""


class HttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__("HTTP {}: {}".format(status, message))
        self.status = status
        self.message = message


class NetworkError(Exception):
    """The API could not be reached at all."""


class BadToken(Exception):
    """The access token cannot be sent as a header. Carries no text, so
    the token can never end up in an error message."""


def clean_token(raw: Any) -> str:
    """Strip an access token and refuse one with spaces or control characters.

    A token read from a CI secret often ends in a newline. Left in, the
    HTTP library rejects the header with an error that quotes the token.
    """
    token = str(raw or "").strip()
    if any(not 33 <= ord(ch) <= 126 for ch in token):
        raise BadToken()
    return token


def run_cli(command: Sequence[str], timeout: int = 60) -> str:
    """Run a vendor CLI command and return its standard output."""
    executable = shutil.which(command[0])
    if not executable:
        raise CliNotFound(command[0])
    try:
        completed = _run(
            [executable] + list(command[1:]),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise CliFailed("{} timed out after {} seconds".format(command[0], timeout)) from error
    except OSError as error:
        raise CliFailed("{} could not be started ({})".format(command[0], type(error).__name__)) from error
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise CliFailed(detail or "{} exited with status {}".format(command[0], completed.returncode))
    return completed.stdout


def _error_message(raw: bytes) -> str:
    """Pull the human-readable message out of an Azure or Google error body."""
    text = raw.decode("utf-8", "replace").strip()
    try:
        payload = json.loads(text)
    except ValueError:
        return text[:300]
    error = payload.get("error") if isinstance(payload, dict) else None
    if isinstance(error, dict) and error.get("message"):
        return str(error["message"])
    if isinstance(payload, dict) and payload.get("message"):
        return str(payload["message"])
    return text[:300]


def request_json(
    method: str,
    url: str,
    token: str,
    body: Optional[Dict[str, Any]] = None,
    timeout: int = 30,
) -> Dict[str, Any]:
    """Send one authenticated JSON request and return the decoded response."""
    if not url.startswith("https://"):
        raise ValueError("refusing to send a token to a non-HTTPS URL")
    token = clean_token(token)
    if not token:
        raise BadToken()
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with _urlopen(request, timeout=timeout) as response:
            raw = response.read()
    except urllib.error.HTTPError as error:
        raise HttpError(error.code, _error_message(error.read())) from error
    except (urllib.error.URLError, OSError) as error:
        raise NetworkError(str(getattr(error, "reason", error))) from error
    try:
        payload = json.loads(raw.decode("utf-8") or "{}")
    except ValueError as error:
        raise HttpError(200, "the API returned a response that is not JSON") from error
    return payload if isinstance(payload, dict) else {}
