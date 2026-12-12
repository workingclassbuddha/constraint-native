"""Edge cases in security-critical code that the main tests didn't reach.

Each test pins a behaviour that matters for safety (rejecting a malformed Host, failing closed, refusing a bad
token), not just a line count.
"""

from __future__ import annotations

import io
import json
import shutil
import socket
from pathlib import Path

import pytest

from runtime.governance import sign_capability
from runtime.schemas import CapabilityGrant, PathEvent
from runtime.storage import RunStore


@pytest.fixture()
def store(tmp_path: Path, monkeypatch) -> RunStore:
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    return RunStore(tmp_path / "runtime.sqlite3")


# --- local API Host check (DNS rebinding) ---------------------------------------------------------------


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.1:8765", "localhost:8765", "LOCALHOST", "[::1]:8765", "[::1]", " localhost ", "[::1]:", "127.0.0.1:"])  # an empty port is still loopback
def test_loopback_hosts_are_accepted(host: str, monkeypatch):
    from runtime.api import _host_allowed

    monkeypatch.delenv("CNA_API_PORT", raising=False)
    assert _host_allowed(host)


@pytest.mark.parametrize(
    "host",
    ["", "evil.example", "127.0.0.1.evil.example", "localhost.evil.example:8765", "[::1", "[::1]x", "::1:8765:9", "127.0.0.1:abc", "[fe80::1]:8765", "0.0.0.0:8765"],
)
def test_anything_else_is_refused(host: str, monkeypatch):
    from runtime.api import _host_allowed

    monkeypatch.delenv("CNA_API_PORT", raising=False)
    assert not _host_allowed(host)


def test_a_pinned_port_must_match(monkeypatch):
    from runtime.api import _host_allowed

    monkeypatch.setenv("CNA_API_PORT", "8765")
    assert _host_allowed("127.0.0.1:8765")
    assert not _host_allowed("127.0.0.1:9999")
    assert not _host_allowed("127.0.0.1")
    assert not _host_allowed("[::1]:")


@pytest.mark.parametrize(("header", "expected"), [(None, None), ("", None), ("7", 7), ("-1", None), ("abc", None)])
def test_last_event_id_only_accepts_non_negative_integers(header, expected):
    from starlette.requests import Request

    from runtime.api import _last_event_id

    headers = [] if header is None else [(b"last-event-id", header.encode())]
    assert _last_event_id(Request({"type": "http", "headers": headers})) == expected


# --- proof files ----------------------------------------------------------------------------------------


def _export(store: RunStore, tmp_path: Path) -> Path:
    from runtime.reports import export_proof_report
    from runtime.schemas import ProofReportRequest

    for action in ("launch", "shutdown"):
        store.append_path_event(PathEvent(runId="edge_run", sequence=store.next_path_sequence("edge_run"), type="policy_decision", subject="t", action=action, data={}))
    report = export_proof_report(store, ProofReportRequest(pathKey="edge_run", outDir=str(tmp_path / "reports"), includeRawJson=True), tmp_path)
    return Path(report.reportPath).parent


def test_a_bare_path_json_verifies_and_rejects_tampering(store: RunStore, tmp_path: Path):
    from runtime.proof import verify_proof_file

    bundle = _export(store, tmp_path)
    assert verify_proof_file(bundle / "path.json").valid
    payload = json.loads((bundle / "path.json").read_text(encoding="utf-8"))
    payload["events"][0]["action"] = "something-else"
    tampered = tmp_path / "tampered.json"
    tampered.write_text(json.dumps(payload), encoding="utf-8")
    assert not verify_proof_file(tampered).valid


def test_report_md_verifies_its_bundle(store: RunStore, tmp_path: Path):
    from runtime.proof import verify_proof_file

    assert verify_proof_file(_export(store, tmp_path) / "report.md").valid


def test_files_that_are_not_proofs_are_rejected(tmp_path: Path):
    from runtime.proof import verify_proof_file

    other = tmp_path / "other.json"
    other.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    assert not verify_proof_file(other).valid
    assert verify_proof_file(empty_dir).reason == "proof bundle manifest not found"


def test_a_pin_that_matches_no_signer_is_refused(store: RunStore, tmp_path: Path):
    from runtime.proof import verify_proof_file

    bundle = _export(store, tmp_path)
    for target in (bundle, bundle / "path.json"):
        result = verify_proof_file(target, trusted_fingerprints=["0123456789abcdef"])
        assert not result.valid and result.reason == "no pinned key matches this bundle's signers"


def test_pinned_record_is_independent_of_the_key_file_but_the_full_bundle_includes_it(store: RunStore, tmp_path: Path):
    from runtime.proof import verify_proof_file
    from runtime.signing import verification_key_fingerprint

    bundle = _export(store, tmp_path)
    fingerprint = verification_key_fingerprint(json.loads((bundle / "verification-key.json").read_text())["publicKey"])
    copy = tmp_path / "copy"
    shutil.copytree(bundle, copy)
    pins = [fingerprint[:16]]
    assert verify_proof_file(copy, trusted_fingerprints=pins).valid
    for damage in ("corrupt", "missing"):
        if damage == "corrupt":
            (copy / "verification-key.json").write_text("{not json", encoding="utf-8")
        else:
            (copy / "verification-key.json").unlink()
        # Events still carry their own keys. V2 also signs the contents of the exported key file.
        record = verify_proof_file(copy / "path.json", trusted_fingerprints=pins)
        assert record.valid and record.keyPinned and record.verifiedFiles == ["path.json"]
        bundle_result = verify_proof_file(copy, trusted_fingerprints=pins)
        assert not bundle_result.valid and bundle_result.tampered
        assert "verification-key.json" in bundle_result.reason


# --- signing fails closed -------------------------------------------------------------------------------


def test_signing_refuses_when_the_trust_store_is_unavailable(monkeypatch):
    from runtime import signing
    from runtime.trust import TrustStore

    def broken(_self):
        raise OSError("keychain locked")

    monkeypatch.delenv("CNA_GOVERNANCE_SIGNING_KEY", raising=False)
    monkeypatch.delenv("CNA_ED25519_SIGNING_KEY", raising=False)
    monkeypatch.setattr(TrustStore, "load_or_create", broken)
    with pytest.raises(RuntimeError, match="refusing to sign"):
        signing.signing_key()


@pytest.mark.parametrize(("signature", "algorithm"), [(None, "unsigned"), ("", "unsigned"), ("ed25519:abc", "ed25519"), ("rot13:abc", "unknown")])
def test_signature_algorithm_labels(signature, algorithm):
    from runtime.signing import signature_algorithm

    assert signature_algorithm(signature) == algorithm


@pytest.mark.parametrize("signature", ["ed25519:not-base64!!", "ed25519:", "rot13:abc", ""])
def test_malformed_signatures_never_verify(store: RunStore, signature: str):
    from runtime.signing import verify_json_signature

    assert verify_json_signature({"a": 1}, signature) is False


# --- session broker and relay ---------------------------------------------------------------------------


def _broker(store: RunStore, tmp_path: Path):
    from runtime.session_broker import SessionBroker

    workspace = tmp_path / "capsule"
    workspace.mkdir()
    (workspace / "README.md").write_text("broker edge\n", encoding="utf-8")
    grant = sign_capability(CapabilityGrant(subject="agent:t", capability="mcp.tool.call", scopes=["mcp.tool.call"], pathPolicies=["."], budget={"maxCalls": 10, "remainingCalls": 10}))
    store.save_capability_grant(grant)
    return SessionBroker(store=store, session_id="edge", path_key="edge_path", grant_id=grant.grantId, workspace=workspace, source="real_mcp_gateway", canaries={}).start()


def _raw(broker, payload: bytes) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(5)
        conn.connect(str(broker.socket_path))
        conn.sendall(payload)
        return json.loads(conn.makefile("rb").readline())


def test_the_broker_refuses_bad_tokens_and_malformed_requests(store: RunStore, tmp_path: Path):
    broker = _broker(store, tmp_path)
    try:
        assert _raw(broker, b'{"token": "guess", "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}}\n') == {"error": "unauthorized"}
        assert _raw(broker, b"not json\n") == {"error": "malformed request"}
        assert _raw(broker, json.dumps({"token": broker.token, "message": "not an object"}).encode() + b"\n") == {"error": "malformed request"}
        assert "message" in _raw(broker, json.dumps({"token": broker.token, "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}}).encode() + b"\n")
    finally:
        broker.stop()


def test_a_stopped_broker_revokes_its_token(store: RunStore, tmp_path: Path):
    broker = _broker(store, tmp_path)
    socket_path = broker.socket_path
    broker.stop()
    assert broker.token == ""
    assert not socket_path.exists()


def _relay(lines: list[str], env: dict[str, str], monkeypatch) -> list[dict]:
    from runtime.session_broker import run_stdio_relay

    for key in ("CNA_BROKER_SOCKET", "CNA_SESSION_TOKEN"):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    out = io.StringIO()
    run_stdio_relay(io.StringIO("\n".join(lines) + "\n"), out)
    return [json.loads(line) for line in out.getvalue().splitlines() if line]


def test_the_relay_forwards_calls_to_the_broker(store: RunStore, tmp_path: Path, monkeypatch):
    broker = _broker(store, tmp_path)
    try:
        replies = _relay([json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}), ""], broker.relay_env(), monkeypatch)
    finally:
        broker.stop()
    assert replies[0]["id"] == 1 and "result" in replies[0]


def test_the_relay_fails_closed_without_a_session_or_with_a_wrong_token(store: RunStore, tmp_path: Path, monkeypatch):
    request = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "workspace/read", "arguments": {"path": "README.md"}}})
    no_session = _relay([request], {}, monkeypatch)
    assert no_session[0]["error"]["code"] == -32001 and "no tools were run" in no_session[0]["error"]["message"]

    broker = _broker(store, tmp_path)
    try:
        wrong = _relay([request], {"CNA_BROKER_SOCKET": str(broker.socket_path), "CNA_SESSION_TOKEN": "guess"}, monkeypatch)
    finally:
        broker.stop()
    assert wrong[0]["error"]["code"] == -32001 and "unauthorized" in wrong[0]["error"]["message"]

    gone = _relay([request], {"CNA_BROKER_SOCKET": str(tmp_path / "missing.sock"), "CNA_SESSION_TOKEN": "t"}, monkeypatch)
    assert gone[0]["error"]["code"] == -32001


def test_the_relay_reports_parse_errors_without_contacting_the_broker(monkeypatch):
    replies = _relay(["{not json"], {}, monkeypatch)
    assert replies == [{"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}]


# --- egress proxy: hostile or broken input ------------------------------------------------------------------


def _proxy(store: RunStore, allow: list[str]):
    from runtime.egress import EgressProxy

    return EgressProxy(store, "edge_egress", allow).start()


def _closed_port() -> int:
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def test_an_oversized_header_is_dropped_without_forwarding(store: RunStore):
    from runtime.egress import MAX_HEADER_BYTES

    proxy = _proxy(store, ["localhost"])
    try:
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as conn:
            conn.sendall(b"CONNECT localhost:443 HTTP/1.1\r\nX-Pad: " + b"a" * (MAX_HEADER_BYTES + 10))
            assert conn.recv(64) == b""  # closed, nothing forwarded
    finally:
        proxy.stop()
    assert not [event for event in store.list_path_events("edge_egress") if event.data.get("allowed")]


def test_a_client_that_hangs_up_mid_header_is_dropped(store: RunStore):
    proxy = _proxy(store, ["localhost"])
    try:
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as conn:
            conn.sendall(b"CONNECT localhost:443 HTTP/1.1\r\n")
    finally:
        import time

        time.sleep(0.2)
        proxy.stop()
    assert store.list_path_events("edge_egress") == []


def test_an_unreachable_allowed_host_returns_502_and_is_recorded(store: RunStore):
    import base64

    proxy = _proxy(store, ["localhost"])
    port = _closed_port()
    try:
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as conn:
            auth = base64.b64encode(f"cna:{proxy.token}".encode()).decode()
            conn.sendall(f"CONNECT localhost:{port} HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n".encode())
            status = conn.recv(64)
    finally:
        proxy.stop()
    assert status.startswith(b"HTTP/1.1 502")
    event = [item for item in store.list_path_events("edge_egress") if item.action == "network:connect"][-1]
    assert event.data["allowed"] is True and event.data["reason"].startswith("upstream connect failed")


def test_blank_allowlist_entries_never_match():
    from runtime.egress import host_allowed

    assert not host_allowed("example.com", ["", "  ", "*."])
    assert host_allowed("Example.COM.", ["", "example.com"])
