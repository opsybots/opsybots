# connect-account

Deploys a **read-only role** another principal can assume to view findings in this AWS account.
No findings ever leave this account's bucket; the assuming principal only reads them at view time.

## What it grants

- `s3:ListBucket` / `s3:GetObject` on `<resource_prefix>-agent-findings` (read findings)
- `s3:PutObject` on `_config/*/suppressions.json` (managing suppressions)
- `kms:Decrypt` / `Encrypt` / `GenerateDataKey` on the findings CMK
- `lambda:ListFunctions` + `lambda:GetFunction` on `<resource_prefix>-*` and `events:ListRules`
  (agent-status overlay)

Trust is restricted to `hub_principal_arn` and guarded by `external_id`.

## Usage

```bash
terraform init
terraform apply \
  -var 'resource_prefix=opsybots' \
  -var 'hub_principal_arn=arn:aws:iam::<TRUSTED_ACCOUNT_ID>:user/<you>' \
  -var 'external_id=<a-long-random-string>' \
  -var 'findings_kms_key_arn=arn:aws:kms:<region>:<acct>:key/<key-id>'
```

The printed `role_arn` can then be assumed by the trusted principal (with the same `external_id`)
to read this account's findings.
