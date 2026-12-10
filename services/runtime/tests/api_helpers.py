from __future__ import annotations

from fastapi.testclient import TestClient

LOOPBACK_BASE_URL = "http://127.0.0.1:8765"


def local_api_client(app) -> TestClient:
    """A client that authenticates like the native app: loopback Host plus the local API token."""
    from runtime.api import local_api_token

    return TestClient(app, base_url=LOOPBACK_BASE_URL, headers={"X-CNA-Token": local_api_token()})
