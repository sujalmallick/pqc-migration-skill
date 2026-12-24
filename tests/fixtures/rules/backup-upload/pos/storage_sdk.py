import boto3
from minio import Minio

s3_client = boto3.client("s3")
s3_client.upload_file("dump.zst", "my-bucket", "backups/dump.zst")
