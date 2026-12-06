"""An in-process S3 (moto) for the S3 utilities' tests: no network, no real AWS."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

ENV = {"S3_REGION": "us-east-1", "S3_ACCESS_KEY_ID": "testing",
       "S3_SECRET_ACCESS_KEY": "moto-" + "secret1"}  # fmt: skip


@pytest.fixture
def s3(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """A boto3 S3 client on moto; the utility under test builds its own from ENV."""
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_S3"):
        monkeypatch.delenv(name, raising=False)
    with moto.mock_aws():
        yield boto3.client("s3", region_name="us-east-1", aws_access_key_id="testing",
                           aws_secret_access_key="testing")  # fmt: skip


def put(client: Any, bucket: str, objects: dict[str, bytes | int], **bucket_args: Any) -> None:
    """Create the bucket (if needed) and put each key; an int value makes that many bytes."""
    names = [b["Name"] for b in client.list_buckets().get("Buckets") or []]
    if bucket not in names:
        client.create_bucket(Bucket=bucket, **bucket_args)
    for key, body in objects.items():
        data = b"x" * body if isinstance(body, int) else body
        client.put_object(Bucket=bucket, Key=key, Body=data)
