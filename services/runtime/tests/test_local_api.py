"""Phase 1 item 7: the local API fails closed.

Threats T-A1 (unauthenticated local caller), T-A2 (DNS rebinding), T-A3 (self-approval needs only API access).
Claims C-A2, C-A3. Reproduces audit experiment E2.
"""

from __future__ import annotations

import stat
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

LOOPBACK = "http://127.0.0.1:8765"


@pytest.fixture()
def api(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("CNA_LOCAL_API_TOKEN", raising=False)
    monkeypatch.delenv("CNA_API_PORT", raising=False)
    monkeypatch.setenv("CNA_SQLITE_PATH", str(tmp_path / "runtime.sqlite3"))
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    import runtime.api as api_module
    from runtime.storage import RunStore

    api_module.STORE = RunStore(tmp_path / "runtime.sqlite3")
    return api_module


def test_without_configured_token_a_private_token_file_is_generated_and_required(api, tmp_path: Path):
    from runtime.state_paths import default_state_dir

    client = TestClient(api.app, base_url=LOOPBACK)

    assert client.get("/setup/status").status_code == 401
    token_file = default_state_dir() / "api-token"
    assert token_file.exists()
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    token = token_file.read_text(encoding="utf-8").strip()
    assert len(token) >= 32
    assert client.get("/setup/status", headers={"X-CNA-Token": token}).status_code == 200


def test_generated_token_is_stable_across_requests(api):
    first = api.local_api_token()
    second = api.local_api_token()

    assert first == second


def test_configured_env_token_still_takes_precedence(api, monkeypatch):
    monkeypatch.setenv("CNA_LOCAL_API_TOKEN", "sidecar-token")
    client = TestClient(api.app, base_url=LOOPBACK)

    assert client.get("/setup/status", headers={"X-CNA-Token": "sidecar-token"}).status_code == 200
    assert client.get("/setup/status", headers={"X-CNA-Token": api._token_from_file()}).status_code == 401


def test_health_stays_open_without_a_token(api):
    client = TestClient(api.app, base_url=LOOPBACK)

    assert client.get("/health").status_code == 200


@pytest.mark.parametrize("host", ["attacker.example:8765", "attacker.example", "192.168.1.20:8765", "localhost.attacker.example:8765"])
def test_foreign_host_headers_are_rejected_even_with_a_valid_token(api, host: str):
    client = TestClient(api.app, base_url=LOOPBACK)
    token = api.local_api_token()

    assert client.get("/setup/status", headers={"X-CNA-Token": token, "Host": host}).status_code == 403
    assert client.get("/health", headers={"Host": host}).status_code == 403


@pytest.mark.parametrize("host", ["127.0.0.1:8765", "localhost:8765", "[::1]:8765", "127.0.0.1", "localhost"])
def test_loopback_host_headers_are_accepted(api, host: str):
    client = TestClient(api.app, base_url=LOOPBACK)

    response = client.get("/setup/status", headers={"X-CNA-Token": api.local_api_token(), "Host": host})

    assert response.status_code == 200


def test_pinned_port_rejects_other_ports(api, monkeypatch):
    monkeypatch.setenv("CNA_API_PORT", "8765")
    client = TestClient(api.app, base_url=LOOPBACK)
    token = api.local_api_token()

    assert client.get("/setup/status", headers={"X-CNA-Token": token, "Host": "127.0.0.1:8765"}).status_code == 200
    assert client.get("/setup/status", headers={"X-CNA-Token": token, "Host": "127.0.0.1:9999"}).status_code == 403


def test_unauthenticated_rebinding_request_cannot_rotate_the_trust_root(api):
    """Audit E2: this used to return 200 and rotate the signing key."""
    from runtime.trust import TrustStore

    before = TrustStore().load_or_create().public_key
    client = TestClient(api.app, base_url="http://attacker.example:8765")

    assert client.post("/trust/rotate", json={"confirm": True}).status_code in {401, 403}
    assert client.post("/trust/rotate", json={"confirm": True}, headers={"Host": "127.0.0.1:8765"}).status_code == 401
    assert TrustStore().status().public_key == before


def test_cors_preflight_from_the_dev_console_still_works(api):
    client = TestClient(api.app, base_url=LOOPBACK)

    response = client.options("/setup/status", headers={"Origin": "http://127.0.0.1:5173", "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "x-cna-token"})

    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://127.0.0.1:5173"


def test_setup_status_reports_the_api_as_protected_in_dev_mode(api):
    client = TestClient(api.app, base_url=LOOPBACK)

    payload = client.get("/setup/status", headers={"X-CNA-Token": api.local_api_token()}).json()

    assert payload["localApiProtected"] is True
