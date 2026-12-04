# whodid

[![tests](https://github.com/prawalpokharel/whodid/actions/workflows/tests.yml/badge.svg)](https://github.com/prawalpokharel/whodid/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/prawalpokharel/whodid/blob/main/LICENSE)
[![PyPI](https://img.shields.io/pypi/v/whodid.svg)](https://pypi.org/project/whodid/)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)

`git blame` for your cloud. Give it a resource and it tells you who created or changed it, when, and with what tool. Works with **AWS**, **Azure** and **Google Cloud**.

> **Alpha.** The test suite runs against stubbed API responses built from each vendor's documentation; no release has been verified against live accounts yet. Check its answers against your cloud console before relying on them, and please [report](https://github.com/prawalpokharel/whodid/issues) what does not match.

```text
$ whodid sg-0abc1234def567890
sg-0abc1234def567890 - AWS us-east-1 - last 90 days - 3 events

WHEN (UTC)        WHO                                          EVENT                          HOW
2026-11-30 14:02  alice@example.com (SSO AdministratorAccess)  AuthorizeSecurityGroupIngress  Console
2026-11-12 09:41  ci-deploy/github-actions                     ModifySecurityGroupRules       Terraform 1.5.7
2026-09-03 17:20  bob                                          CreateSecurityGroup            AWS CLI 2.15.0

1 read-only event hidden (--include-read-only to show)
```

*Sample output rendered from the project's test fixtures.*

## Why

"Who last touched this security group, and was it a person or the pipeline?" The answer is in your cloud's audit log, but getting it means opening a console, building a filter, and reading raw JSON to work out whether a session was a person, a CI job or Terraform. `whodid` does that lookup in one command and prints one line per change, the same way on every cloud.

It reads the audit log each cloud already keeps, so there is nothing to enable in your account:

| Cloud | Audit log it reads | History |
| --- | --- | --- |
| AWS | CloudTrail event history | 90 days |
| Azure | Activity Log | 90 days |
| Google Cloud | Cloud Audit Logs (Admin Activity, System Event) | 400 days |

`whodid` only reads. It makes no call that changes anything in your account.

The table shows who, when, which operation and how. It does not show what the change contained, such as the port that was opened. For that, `--json` includes the request parameters when the audit log recorded them.

## Install

Requires Python 3.9 or newer.

```bash
# AWS (adds boto3)
pip install "whodid[aws]"

# Azure or Google Cloud only (no dependencies)
pip install whodid
```

[pipx](https://pipx.pypa.io) keeps it isolated from your other Python packages and takes the same arguments: `pipx install "whodid[aws]"`.

To try the latest unreleased code, install from GitHub instead: `pip install "whodid[aws] @ git+https://github.com/prawalpokharel/whodid.git"`.

## Use

### AWS

Uses the same credentials and region configuration as the AWS CLI, and needs the `cloudtrail:LookupEvents` permission. The managed policy `AWSCloudTrail_ReadOnlyAccess` includes it.

```bash
whodid sg-0abc1234def567890
whodid my-bucket --provider aws --all-regions
whodid arn:aws:iam::123456789012:role/deploy
```

IAM, CloudFront and Route 53 record their events in `us-east-1`. An ARN for one of those is searched there automatically; for a plain name, pass `--region us-east-1`.

### Azure

Uses your Azure CLI login (`az login`), and needs `Microsoft.Insights/eventtypes/values/read`, which the built-in Reader role includes.

```bash
whodid --provider azure my-nsg
whodid /subscriptions/<id>/resourceGroups/<group>/providers/Microsoft.Network/networkSecurityGroups/my-nsg
```

A full resource id is recognised as Azure and searches only its resource group, which is faster than a name. Changes to child resources, such as a rule inside a network security group, are included.

### Google Cloud

Uses your gcloud login (`gcloud auth login`), and needs `logging.logEntries.list`, which the Logs Viewer role (`roles/logging.viewer`) includes.

```bash
whodid --provider gcp my-vm
whodid projects/my-project/zones/us-central1-a/instances/my-vm
```

### Which cloud is searched

ARNs, AWS ids such as `sg-...` and `i-...`, Azure resource ids and Google resource names are recognised automatically. A plain name like `my-bucket` could belong to any cloud, so `whodid` assumes AWS unless you pass `--provider` or set a default:

```bash
export WHODID_PROVIDER=azure
```

### Options

| Option | What it does |
| --- | --- |
| `--provider` | `aws`, `azure` or `gcp`. |
| `-d`, `--days` | How far back to search. Default 90. Up to 90 on AWS and Azure, 400 on Google Cloud. |
| `-n`, `--limit` | Show at most this many events, newest first. |
| `--json` | Print a JSON array instead of a table. |
| `--include-read-only` | Also show read-only calls. On Google Cloud this also searches Data Access logs. No effect on Azure, whose Activity Log does not record read (GET) requests. |
| `--include-failed` | Also show calls that failed. |
| `--local-time` | Show times in your local timezone instead of UTC. |
| `-r`, `--region` | AWS: region to search. Defaults to the ARN's region, then your configured region. |
| `-p`, `--profile` | AWS: profile to use. |
| `-a`, `--all-regions` | AWS: search every region and add a REGION column. |
| `-s`, `--subscription` | Azure: subscription to search. Defaults to your current `az` subscription. |
| `--project` | Google Cloud: project to search. Defaults to your current `gcloud` project. |

Exit status is `0` when events were found, `1` when nothing was found, `2` on an error, and `130` if you interrupt it.

A name can belong to more than one resource. When a search by name finds one resource, a `Matched by name:` line under the header says which. When it finds several, for example a role and a function with the same name, a RESOURCE column shows which event belongs to which.

### JSON output

`--json` prints one object per event with the same fields on every cloud: `provider`, `time`, `who`, `identity_type`, `event_name`, `event_source`, `how`, `how_label`, `user_agent`, `region`, `source_ip`, `read_only`, `error_code`, `error_message`, `resources`, `target`, `request` and `event_id`. Only the JSON goes to standard output; notes and hints go to standard error.

```bash
whodid sg-0abc1234def567890 --json | jq -r '.[] | select(.how == "console") | .who'
```

### Without the vendor CLI

In CI, where `az` or `gcloud` may not be installed, pass an access token through the environment:

- Azure: `WHODID_AZURE_TOKEN` and `AZURE_SUBSCRIPTION_ID`
- Google Cloud: `WHODID_GCP_TOKEN` and `--project` (or `GOOGLE_CLOUD_PROJECT`)

## Reading the output

### WHO

- **AWS.** An IAM user name, `role/session-name` for an assumed role, or the email and permission set for an IAM Identity Center user. The caller chooses a role's session name, so it is not proof of identity.
- **Azure.** A user's sign-in name. A service principal appears as `app <application id>`; `az ad sp show --id <application id>` gives its name.
- **Google Cloud.** The principal's email. When the log records that a service account was impersonated, the original caller follows in brackets: `deployer@... (via alice@example.com)`.

### HOW

| Cloud | HOW comes from | Values |
| --- | --- | --- |
| AWS | The event's user agent and identity | Console, Terraform, Pulumi, Ansible, CloudFormation, AWS CLI, AWS Tools for PowerShell, SDK, AWS service, AWS internal |
| Google Cloud | The caller's user agent | Console, Terraform, Pulumi, Ansible, Config Connector, gcloud CLI, SDK, Google system event |
| Azure | The application that requested the token, or the identity type | Portal, Azure CLI, Azure PowerShell, Service principal, Managed identity, App `<id>` |

- The Azure Activity Log does not record a user agent, so HOW is coarser there. Terraform running as a service principal shows as `Service principal`, and Terraform using your `az login` shows as `Azure CLI`.
- OpenTofu normally identifies itself as Terraform, so it is reported as Terraform.
- Pulumi is shown without a version, because its user agent does not carry one reliably.
- Anything unrecognised is `Unknown`, with the raw user agent where there is one.
- User agents are set by the client. Treat HOW as a strong hint, not as proof.

## Limits

What is searched:

- **Control-plane changes only.** Reads and writes of your data, such as S3 objects or blob contents, are not in these logs. On Google Cloud, data writes appear only with `--include-read-only`, and only where Data Access logging is enabled (it is kept 30 days by default, not 400).
- **One account, subscription or project per run.** Changes made at the organization, folder, management group or tenant level are not in a project's or subscription's log.
- **Only the built-in history.** Organization trails, CloudTrail Lake, Log Analytics workspaces and log sinks are not read, so 90 days (400 on Google Cloud) is the ceiling even if you keep longer history elsewhere.
- **Audit logs lag by a few minutes.** A change made a moment ago may not be there yet.

How names are matched:

- **AWS matches the name exactly**, and records some resources by ARN and others by name. If a name finds nothing, try the ARN, and the other way round. A change made through a call that does not name the resource will not appear.
- **An AWS ARN is also searched by its bare name**, because many events record only the name. A hit on the name is dropped when it clearly belongs to another service (an S3 bucket called `deploy` is not the IAM role `deploy`), and labelled otherwise.
- **Azure and Google Cloud match a bare name against resource names**, not against the resource group, project, location or namespace that contains them, so `web` does not match `web-2` or everything in a group called `web`.
- **Google Cloud paths must match the log's form.** Some services record the project number or `_` where you would type the project id; a bare name avoids the problem.

Other limits:

- **AWS `--all-regions`** uses the region list bundled with your installed `boto3`, so a very new region needs a recent `boto3`. Regions that could not be searched are named in a warning.
- **AWS reads at most 10,000 events per name and region**, at CloudTrail's limit of two requests per second, and warns if it stops there. Use `--days` or `--limit` on a busy resource.
- **Azure name searches read the whole subscription's log** for the time window and filter locally. A full resource id or a smaller `--days` is faster.
- **Azure does not log requests rejected before they start**, so `--include-failed` shows operations that failed, not denied attempts.
- **Google Cloud Policy Denied logs are not searched.**
- **Azure public cloud only.** Azure Government and Azure China are not supported yet.

## Contributing

Contributions are welcome, and small ones are the most useful: a user agent that is classified wrongly, an identity that prints badly, an error message that left you guessing. Each cloud is a back end behind one small interface, so adding another cloud does not touch the existing ones. [CONTRIBUTING.md](https://github.com/prawalpokharel/whodid/blob/main/CONTRIBUTING.md) covers setup, tests, detection rules and new back ends. Security reports: see [SECURITY.md](https://github.com/prawalpokharel/whodid/blob/main/SECURITY.md).

## License

[MIT](https://github.com/prawalpokharel/whodid/blob/main/LICENSE)
