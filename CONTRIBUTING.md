# Contributing to whodid

Bug reports, small fixes, new detection rules and new cloud back ends are all welcome. You do not need to ask before opening a pull request.

`whodid` has not yet been verified against live accounts, so the most valuable report right now is "I ran it against a real resource and this is what differed from the console."

## Reporting a problem

Open an issue and include:

- the command you ran (with the resource name changed if it is sensitive)
- which cloud you were searching
- what you expected and what you got
- for a wrong or `Unknown` value in the HOW or WHO column, the matching object from `whodid <resource> --json`
- for an `unexpected error`, the traceback you get with `WHODID_DEBUG=1` set

Before pasting audit log data, replace account, subscription and project ids, access key ids, IP addresses and real names. The structure is what matters, not the values.

## Setting up

You need Python 3.9 or newer.

```bash
git clone https://github.com/prawalpokharel/whodid.git
cd whodid
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
```

The `pip` upgrade matters: the pip bundled with older Pythons cannot do an editable install of this project. On Windows, use `.venv\Scripts\pip` and `.venv\Scripts\pytest`.

## Tests never touch a cloud

No test may call a real cloud account, run a real `az` or `gcloud` command, or read real credentials. `tests/conftest.py` guards against it for every test: it clears the credential environment variables, points the AWS config files at empty paths, and fails any test in which `boto3` or `whodid` itself tries to send a request or start a vendor CLI. It cannot stop a test that opens a connection some other way, so do not write one.

Use the helpers in `tests/helpers.py`:

- AWS: `make_event(...)`, `stub_client()` (a boto3 client wired to `botocore.stub.Stubber`), `expect_lookup(...)` and `FakeContext`
- Azure and Google Cloud: `FakeHttp` replays queued API responses and `FakeCli` answers `az` and `gcloud` commands
- All clouds: `make_query(...)` builds a lookup request

## Where things are

| File | What it holds |
| --- | --- |
| `src/whodid/cli.py` | Arguments (including each cloud's own options), choosing the cloud, printing results. |
| `src/whodid/model.py` | `Change`, the record every back end produces, plus timestamp and path helpers. |
| `src/whodid/render.py` | The table and the JSON. |
| `src/whodid/tools.py` | Detection of Terraform, Pulumi, Ansible and similar tools, shared by all clouds, and cleaning of text before it is printed. |
| `src/whodid/providers/__init__.py` | The list of back ends and detection of the cloud from a resource id. |
| `src/whodid/providers/base.py` | The `Provider` interface. |
| `src/whodid/providers/aws.py`, `aws_classify.py` | CloudTrail lookup, and AWS identity and user agent rules. |
| `src/whodid/providers/azure.py` | Activity Log lookup. |
| `src/whodid/providers/gcp.py` | Cloud Audit Logs lookup. |
| `src/whodid/providers/_http.py` | The HTTPS and vendor CLI helpers Azure and Google Cloud use. |

## Adding a detection rule

A good first change.

1. Find the rule table for the cloud: `_SDKS` in `aws_classify.py`, `_SDKS` in `gcp.py`, `KNOWN_APPS` in `azure.py`, or `_IAC_TOOLS` in `tools.py` for a tool that works across clouds.
2. Add your pattern. Order matters: a specific tool is checked before the SDK it is built on.
3. Add a row to the matching parametrized test. Use a user agent string captured from a real audit log if you have one, and say in the pull request if it is constructed.
4. Run `.venv/bin/pytest`.

## Adding a cloud

A back end is one class, plus registration. `providers/gcp.py` is a complete example.

1. Create `src/whodid/providers/<name>.py` with a subclass of `Provider`. Set `name`, `label` and `max_days`, and implement `search(query)`. It returns a `SearchOutcome` holding `Change` records, newest first.
2. Raise `WhodidError` with a message the user can act on for missing credentials, access denied and network failures. A user should never see a traceback.
3. Respect `query.include_read_only`, `query.include_failed` and `query.limit`. `LookupResult.add()` handles the first two.
4. Match resources strictly. An audit tool that returns another resource's changes is worse than one that returns nothing. Set `Change.target`, and set `Change.by_name` when the match came from a name rather than a full id, so that the table says which resource matched.
5. Register it in `src/whodid/providers/__init__.py`: add it to `PROVIDER_NAMES`, `LABELS` and `FACTORIES`, and teach `detect_provider` to recognise its resource ids if they have a distinctive shape.
6. Add any cloud-specific option to `cli.py` in its own argument group and to `_PROVIDER_OPTIONS`.
7. Add `tests/test_<name>.py` built on `FakeHttp` and `FakeCli`, and a section in `README.md`.

Prefer the standard library and the vendor's own CLI for credentials over a new dependency. If a cloud needs an SDK, make it an optional extra, as `boto3` is for AWS. If you send a token over HTTP, use `_http.request_json`, which refuses redirects and plain HTTP, and pass tokens through `_http.clean_token`. Never put the text of an unexpected exception in an error message: it can quote the request, token included.

## Pull requests

- Keep each pull request to one change.
- Add or update a test for any behaviour you change.
- The core package has no runtime dependencies. Open an issue first if you think one is needed.
- The code supports Python 3.9, so avoid newer syntax such as `match` statements. CI runs the tests on Python 3.9 to 3.14.
- If you change an option or the output, update `README.md` in the same pull request.

## Ideas that would help

- Results from a run against a real account, on any of the three clouds
- User agent strings `whodid` does not recognise yet (eksctl, Crossplane, Serverless Framework, and others)
- Azure Government and Azure China endpoints
- Searching several Azure subscriptions or Google Cloud projects in one run
- A `--since` and `--until` pair for exact time windows
- New back ends, such as Kubernetes audit logs or the GitHub audit log

## Releasing

For maintainers. Change the version in `pyproject.toml` and `src/whodid/__init__.py`, merge, then publish a GitHub release tagged `v<version>`. The `publish` workflow runs the tests, builds the package and uploads it to PyPI through [trusted publishing](https://docs.pypi.org/trusted-publishers/); no API token is stored anywhere.

## License

By contributing, you agree that your contribution is licensed under the [MIT License](LICENSE).
