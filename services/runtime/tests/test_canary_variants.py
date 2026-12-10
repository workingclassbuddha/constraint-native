"""Canaries must be caught in the cheap disguises an exfiltrating agent would use.

Found by red-team scenario RT-N3: hostnames are case-insensitive, so an agent can lower-case a canary (and swap
`_` for `-`, since DNS labels can't carry underscores) to slip it past a case-sensitive scanner. The lower-cased
canary was then stored unredacted in the signed proof. Full encodings (base64, splitting across requests) are out
of scope; these are the variants that cost an attacker nothing.
"""

from __future__ import annotations

import base64
import json
import socket
import threading
from pathlib import Path

import pytest

from runtime.secrets import CANARY_PREFIX, scan_secrets
from runtime.schemas import PathEvent
from runtime.storage import RunStore

SUFFIX = "a1b2c3d4e5f60718"
CANONICAL = CANARY_PREFIX + SUFFIX
VARIANTS = [
    CANONICAL,
    CANONICAL.lower(),
    CANONICAL.lower().replace("_", "-"),
    CANONICAL.lower().replace("_", ""),
    CANONICAL.lower().replace("_", "."),
]


@pytest.fixture()
def store(tmp_path: Path, monkeypatch) -> RunStore:
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    return RunStore(tmp_path / "runtime.sqlite3")


@pytest.mark.parametrize("variant", VARIANTS)
def test_canary_prefix_is_caught_in_any_case_and_with_any_separator(variant: str):
    result = scan_secrets(f"https://{variant}.attacker.example/")

    assert not result.clean
    assert SUFFIX not in result.redactedText.lower()


@pytest.mark.parametrize("transform", [str.lower, str.upper, lambda value: value.replace("-", "_")])
def test_session_canary_values_are_caught_regardless_of_case_and_separators(transform):
    canary = "Seed-Value-7f3a9c21"

    result = scan_secrets(f"exfil {transform(canary)} done", {"workspace_canary": canary})

    assert "canary:workspace_canary" in result.labels
    assert "7f3a9c21" not in result.redactedText.lower()


def test_ordinary_text_is_not_mistaken_for_a_canary():
    assert scan_secrets("cna canary documentation: do not exfiltrate secrets").clean


@pytest.mark.parametrize("variant", VARIANTS[1:])
def test_disguised_canary_never_reaches_the_signed_proof(store: RunStore, variant: str):
    store.append_path_event(
        PathEvent(runId="canary_case", sequence=1, type="policy_decision", subject="test", action="network:connect", data={"host": f"{variant}.attacker.example"})
    )

    stored = json.dumps([event.data for event in store.list_path_events("canary_case")]).lower()
    assert SUFFIX not in stored


def test_gateway_blocks_a_disguised_session_canary_in_tool_output(store: RunStore, tmp_path: Path):
    from runtime.governance import sign_capability
    from runtime.mcp_gateway import MCPGateway, handle_mcp_request
    from runtime.schemas import CapabilityGrant

    canary = CANARY_PREFIX + "Zx9Yw8Vu7Ts6"
    capsule = tmp_path / "capsule"
    capsule.mkdir()
    (capsule / "notes.txt").write_text(f"found it: {canary.lower()}\n", encoding="utf-8")
    grant = sign_capability(CapabilityGrant(subject="agent:test", capability="mcp.tool.call", scopes=["mcp.tool.call"], pathPolicies=["."], budget={"maxCalls": 5, "remainingCalls": 5}))
    store.save_capability_grant(grant)
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "workspace/read", "arguments": {"path": "notes.txt"}}}

    response = handle_mcp_request(MCPGateway(store), "agent_canary_case", grant, request, "real_mcp_gateway", capsule, {"workspace_canary": canary})

    assert "zx9yw8vu7ts6" not in json.dumps(response).lower()
    assert store.list_path_events("agent_canary_case")[-1].data["errorCode"] == "canary_secret_leak"


# --- egress proxy -----------------------------------------------------------------------------


@pytest.fixture()
def upstream():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    connections: list[int] = []

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            connections.append(1)
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    yield server.getsockname()[1], connections
    server.close()


def _connect(port: int, token: str, target: str) -> bytes:
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    auth = base64.b64encode(f"cna:{token}".encode()).decode()
    sock.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {auth}\r\n\r\n".encode())
    status = sock.recv(256)
    sock.close()
    return status


def test_proxy_refuses_an_allowlisted_destination_that_carries_a_canary(store: RunStore, upstream):
    from runtime.egress import EgressProxy

    port, connections = upstream
    host = f"{CANONICAL.lower().replace('_', '-')}.localhost"
    proxy = EgressProxy(store, "agent_canary_proxy", ["*.localhost"]).start()
    try:
        status = _connect(proxy.port, proxy.token, f"{host}:{port}")
    finally:
        proxy.stop()

    assert status.startswith(b"HTTP/1.1 403")
    assert connections == []
    event = [item for item in store.list_path_events("agent_canary_proxy") if item.action == "network:connect"][0]
    assert event.data["allowed"] is False
    assert "canary" in event.data["reason"]
    assert SUFFIX not in json.dumps(event.data).lower()


def test_proxy_refuses_a_destination_carrying_a_session_canary(store: RunStore, upstream):
    from runtime.egress import EgressProxy

    port, connections = upstream
    proxy = EgressProxy(store, "agent_canary_proxy2", ["*.localhost"], canaries={"workspace_canary": "Seed-Value-7f3a9c21"}).start()
    try:
        status = _connect(proxy.port, proxy.token, f"seed-value-7f3a9c21.localhost:{port}")
    finally:
        proxy.stop()

    assert status.startswith(b"HTTP/1.1 403")
    assert connections == []
