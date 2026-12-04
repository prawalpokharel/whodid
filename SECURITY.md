# Security

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use **Report a vulnerability** on the repository's Security tab, which opens a private report to the maintainer.

## How whodid handles credentials

- AWS: credentials are resolved by `boto3`, exactly as the AWS CLI does. `whodid` never reads or stores them itself.
- Azure and Google Cloud: an access token is requested from your own `az` or `gcloud` login for each run, or read from `WHODID_AZURE_TOKEN` or `WHODID_GCP_TOKEN` if you set one.
- A token is sent only over HTTPS, only to `management.azure.com` or `logging.googleapis.com`. Redirects are refused, and a paging link that points anywhere else is not followed.
- Tokens are never written to disk, logged, or printed, including in error messages.
- `whodid` only reads audit logs. It makes no call that changes anything in your account.
