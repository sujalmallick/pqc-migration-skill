# PQC Migration Full Report

After enabling hybrid TLS the site is quantum-safe.

## Findings

- `deploy.sh:2` [high/infra]: `curl -H "Authorization: Bearer sk_live_1234567890abcdef" https://api.example.com`
- `app.env:1` [high/src]: `API_KEY="my-leaked-api-key-value"`

## Backup Key Generation

```sh
openssl rand -base64 32 > /etc/app/backup.key
```
