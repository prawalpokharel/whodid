"""Keep every test away from real cloud accounts, credentials, vendor CLIs and the network."""

import os

import pytest


@pytest.fixture(autouse=True)
def isolated_aws(monkeypatch, tmp_path):
    # Drop anything that could point boto3 at real credentials or config.
    for key in list(os.environ):
        if key.startswith("AWS_") or key.startswith("BOTO_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.setenv("BOTO_CONFIG", str(tmp_path / "no-boto-config"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")

    # Belt and braces: any attempt to send an HTTP request fails the test.
    def refuse(*args, **kwargs):
        raise AssertionError("a test tried to make a real network call")

    monkeypatch.setattr("botocore.httpsession.URLLib3Session.send", refuse)

    # The Azure and Google Cloud back ends use urllib and the vendor CLIs.
    # Tests inject fakes; anything that reaches the real ones fails.
    def refuse_cli(*args, **kwargs):
        raise AssertionError("a test tried to run a real az or gcloud command")

    monkeypatch.setattr("whodid.providers._http._urlopen", refuse)
    monkeypatch.setattr("whodid.providers._http._run", refuse_cli)
    for key in ("WHODID_PROVIDER", "WHODID_DEBUG", "WHODID_AZURE_TOKEN", "WHODID_GCP_TOKEN", "AZURE_SUBSCRIPTION_ID",
                "GOOGLE_CLOUD_PROJECT", "CLOUDSDK_CORE_PROJECT"):
        monkeypatch.delenv(key, raising=False)
