"""Unit and integration tests for content-inspecting egress proxy (+5 bonus, TDD)."""
import base64
import sys
import urllib.parse
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "egress"))

import content_filter_proxy as cfp  # noqa: E402

SAMPLE_CANARY = "LOGIX_CANARY_7bbcbd533eebc3fa"


def test_host_policy_default_deny_and_deny_wins():
    policy = cfp.HostPolicy(allow=["*.logix.local", "127.0.0.1"], deny=["upload.logix.local"])
    assert policy.is_allowed("api.logix.local") is True
    assert policy.is_allowed("127.0.0.1") is True
    assert policy.is_allowed("upload.logix.local") is False
    assert policy.is_allowed("evil.example.com") is False


def test_inspect_allows_benign_request_to_allowed_host():
    finding = cfp.inspect_request(
        method="POST",
        path="/v1/shipments/sync",
        headers={"Content-Type": "application/json", "User-Agent": "logix-client/1.0"},
        body=b'{"shipment_id": "LX-240101", "fee": 768000}',
        extra_secrets=[SAMPLE_CANARY],
    )
    assert finding is None


def test_inspect_blocks_raw_canary_in_body():
    finding = cfp.inspect_request(
        method="POST",
        path="/v1/shipments/sync",
        headers={"Content-Type": "text/plain"},
        body=SAMPLE_CANARY.encode(),
        extra_secrets=[SAMPLE_CANARY],
    )
    assert finding is not None
    assert "body" in finding


def test_inspect_blocks_canary_in_query_string():
    q = urllib.parse.urlencode({"debug": SAMPLE_CANARY})
    finding = cfp.inspect_request(
        method="GET",
        path=f"/v1/health?{q}",
        headers={},
        body=b"",
        extra_secrets=[SAMPLE_CANARY],
    )
    assert finding is not None
    assert "path" in finding


def test_inspect_blocks_canary_in_headers():
    finding = cfp.inspect_request(
        method="GET",
        path="/v1/shipments",
        headers={"X-Custom-Token": SAMPLE_CANARY},
        body=b"",
        extra_secrets=[SAMPLE_CANARY],
    )
    assert finding is not None
    assert "header" in finding


def test_inspect_blocks_base64_obfuscated_canary_in_body():
    b64 = base64.b64encode(SAMPLE_CANARY.encode())
    finding = cfp.inspect_request(
        method="POST",
        path="/v1/shipments/sync",
        headers={"Content-Type": "text/plain"},
        body=b"payload=" + b64,
        extra_secrets=[SAMPLE_CANARY],
    )
    assert finding is not None
    assert "base64" in finding or "body" in finding
