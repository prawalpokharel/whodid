import io
import json
import subprocess
import urllib.error

import pytest

from whodid.providers import _http


class FakeResponse:
    def __init__(self, payload):
        self._raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_request_json_sends_a_bearer_token_and_decodes_the_reply(monkeypatch):
    seen = {}

    def fake_urlopen(request, timeout):
        seen["url"] = request.full_url
        seen["method"] = request.get_method()
        seen["auth"] = request.get_header("Authorization")
        seen["body"] = request.data
        return FakeResponse({"value": [1, 2]})

    monkeypatch.setattr(_http, "_urlopen", fake_urlopen)

    reply = _http.request_json("POST", "https://example.test/api", "tok", {"a": 1})

    assert reply == {"value": [1, 2]}
    assert seen == {
        "url": "https://example.test/api",
        "method": "POST",
        "auth": "Bearer tok",
        "body": b'{"a": 1}',
    }


def test_request_json_refuses_plain_http():
    with pytest.raises(ValueError):
        _http.request_json("GET", "http://example.test/api", "tok")


def test_http_errors_carry_the_status_and_the_api_message(monkeypatch):
    def fake_urlopen(request, timeout):
        body = io.BytesIO(json.dumps({"error": {"code": 403, "message": "Permission denied on project"}}).encode())
        raise urllib.error.HTTPError(request.full_url, 403, "Forbidden", {}, body)

    monkeypatch.setattr(_http, "_urlopen", fake_urlopen)

    with pytest.raises(_http.HttpError) as caught:
        _http.request_json("GET", "https://example.test/api", "tok")

    assert caught.value.status == 403
    assert caught.value.message == "Permission denied on project"


def test_connection_failures_become_network_errors(monkeypatch):
    def fake_urlopen(request, timeout):
        raise urllib.error.URLError("name resolution failed")

    monkeypatch.setattr(_http, "_urlopen", fake_urlopen)

    with pytest.raises(_http.NetworkError, match="name resolution failed"):
        _http.request_json("GET", "https://example.test/api", "tok")


def test_run_cli_reports_a_missing_program(monkeypatch):
    monkeypatch.setattr(_http.shutil, "which", lambda name: None)

    with pytest.raises(_http.CliNotFound):
        _http.run_cli(["az", "account", "show"])


def test_run_cli_returns_output_and_raises_on_failure(monkeypatch):
    monkeypatch.setattr(_http.shutil, "which", lambda name: "/usr/bin/" + name)
    results = [
        subprocess.CompletedProcess(["az"], 0, stdout="hello\n", stderr=""),
        subprocess.CompletedProcess(["az"], 1, stdout="", stderr="Please run 'az login'"),
    ]
    commands = []

    def fake_run(command, **kwargs):
        commands.append(command)
        return results.pop(0)

    monkeypatch.setattr(_http, "_run", fake_run)

    assert _http.run_cli(["az", "account", "show"]) == "hello\n"
    assert commands[0] == ["/usr/bin/az", "account", "show"]
    with pytest.raises(_http.CliFailed, match="az login"):
        _http.run_cli(["az", "account", "show"])


def test_redirects_are_refused_so_the_token_cannot_follow_one():
    handler = _http._NoRedirect()

    assert handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example/") is None
