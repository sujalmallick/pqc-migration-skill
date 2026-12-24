#!/usr/bin/env sh
pg_dump "$DATABASE_URL" | zstd > dump.sql.zst
aws s3 cp dump.sql.zst s3://example-bucket/backups/
azcopy copy dump.sql.zst https://acct.blob.core.windows.net/backups/
