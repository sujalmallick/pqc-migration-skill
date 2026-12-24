# PQC Migration Full Report

## Findings

- `deploy.sh:12` [high/infra]: `curl -H "Authorization: Bearer [REDACTED]" https://api.example.com`
- `id_rsa:1` [low/src]: `-----BEGIN RSA PRIVATE KEY----- [content hidden]`

## Backup Key Generation (Safe)

```sh
sudo sh -c 'umask 077; [ -e /etc/app/backup.key ] || openssl rand -base64 32 > /etc/app/backup.key'
```

## Action Plan

| Item | Owner | Effort | Done criteria | Regression check |
| :--- | :--- | :--- | :--- | :--- |
| Enable X25519MLKEM768 on edge | Platform | S | `check_tls.py` returns `PQ_KEY_EXCHANGE_OK` | Weekly TLS probe in CI |
| Encrypt DB backups off-VM | Ops | M | Key stored off-VM and restore tested | Alert on backup job failure |
