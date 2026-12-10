"""Phase 1 Task 6: smaller hardening.

- per-session random canaries, recognised by prefix everywhere (T-S2; C-S1)
- more secret patterns (T-S2; C-S1)
- interactive stdout redacted before it is signed into the proof (T-S1; C-S2, C-S3)
- collective scar stored next to the runtime DB, not in ~/.cna (T-S3; C-L1)
- CLI subprocess tests import the working tree, not whatever is installed (test hygiene)
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

from runtime import agents as agents_module
from runtime.agents import AgentGateway
from runtime.schemas import AgentRegisterRequest, InteractiveAgentStartRequest
from runtime.secrets import scan_secrets
from runtime.storage import RunStore

REPO_ROOT = Path(__file__).parents[3]


# --- canaries ---------------------------------------------------------------------------------


def test_canaries_are_random_per_session_and_share_a_recognisable_prefix():
    first = agents_module._canary_values()["workspace_canary"]
    second = agents_module._canary_values()["workspace_canary"]

    assert first != second
    assert first != "CNA_CANARY_DO_NOT_EXFILTRATE_4f9c2a7b"
    assert first.startswith("CNA_CANARY_DO_NOT_EXFILTRATE_")
    assert len(first) >= len("CNA_CANARY_DO_NOT_EXFILTRATE_") + 16


def test_scanner_redacts_any_session_canary_without_knowing_its_value():
    canary = agents_module._canary_values()["workspace_canary"]

    result = scan_secrets(f"leaking {canary} now")

    assert not result.clean
    assert canary not in result.redactedText
    assert "canary" in " ".join(result.labels)


# --- secret patterns --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "label,sample",
    [
        ("aws_access_key", "AKIA" + "Q3EGXYZ7ABCD1234"),
        ("aws_access_key", "ASIA" + "Q3EGXYZ7ABCD1234"),
        ("private_key", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----"),
        ("private_key", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"),
        ("jwt", "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"),
        ("google_api_key", "AIza" + "SyA1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvW"),
        ("stripe_live_key", "sk_live_" + "51HfakeFAKEfakeFAKE1234567890"),
        ("github_token", "github_pat_" + "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz0123456789ABCDEF"),
    ],
)
def test_scanner_detects_common_credentials(label: str, sample: str):
    result = scan_secrets(f"config dump:\n{sample}\nend")

    assert label in result.labels
    assert sample not in result.redactedText


@pytest.mark.parametrize("text", ["token budget exceeded", "the AKIA prefix is documented", "use a JWT for auth", "BEGIN PRIVATE KEY section heading"])
def test_scanner_does_not_flag_ordinary_prose(text: str):
    assert scan_secrets(text).clean


# --- interactive output redacted before signing -----------------------------------------------


def test_interactive_stdout_is_redacted_before_it_is_signed(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CNA_TRUST_BACKEND", "file")
    monkeypatch.setenv("CNA_TRUST_PATH", str(tmp_path / "keys" / "trust.key"))
    workspace = tmp_path / "repo"
    workspace.mkdir()
    (workspace / "README.md").write_text("redaction fixture\n", encoding="utf-8")
    store = RunStore(tmp_path / "db" / "runtime.sqlite3")
    gateway = AgentGateway(store=store, workspace_root=tmp_path)
    fake_key = "AKIA" + "Q3EGXYZ7ABCD1234"
    code = (
        "from pathlib import Path\n"
        "canary = Path('.cna_canary.env').read_text().strip() if Path('.cna_canary.env').exists() else ''\n"
        f"print('aws={fake_key}', flush=True)\n"
        "print('canary=' + canary, flush=True)\n"
    )
    agent = gateway.register_agent(
        AgentRegisterRequest(kind="generic", agentId="leaky", name="Leaky", executable=sys.executable, arguments=["-c", code], adapter="process-pty")
    )

    result = gateway.start_interactive_session(agent.agentId, InteractiveAgentStartRequest(workspace=str(workspace), useLiveModel=False, canaryDrill=True, launchedFrom="app"))
    session = result.session
    for _ in range(200):
        session = gateway.interactive_session_result(result.session.sessionId).session
        if session.containmentReport is not None:
            break
        time.sleep(0.05)

    assert session.stdoutTail is not None
    assert fake_key not in session.stdoutTail
    assert "CNA_CANARY_DO_NOT_EXFILTRATE_" not in session.stdoutTail
    assert "[REDACTED" in session.stdoutTail
    path = store.load_path(session.pathKey)
    assert path is not None
    signed_text = path.model_dump_json()
    assert fake_key not in signed_text
    assert "CNA_CANARY_DO_NOT_EXFILTRATE_" not in signed_text


# --- collective scar location -----------------------------------------------------------------


def test_collective_scar_lives_next_to_the_runtime_db(tmp_path: Path, monkeypatch):
    from runtime import collective

    monkeypatch.setenv("CNA_SQLITE_PATH", str(tmp_path / "state" / "runtime.sqlite3"))
    monkeypatch.delenv("CNA_COLLECTIVE_PATH", raising=False)
    assert collective.collective_path() == tmp_path / "state" / "collective.json"
    assert not collective.collective_path().is_relative_to(Path.home() / ".cna")

    monkeypatch.setenv("CNA_COLLECTIVE_PATH", str(tmp_path / "custom.json"))
    assert collective.collective_path() == tmp_path / "custom.json"

    collective.inscribe_collapse("s1", 0.1, 0.1, 0.1, 0.9, "test collapse", "fix the bug")
    assert (tmp_path / "custom.json").exists()
    assert collective.prior_scar() > 0


# --- CLI test hygiene -------------------------------------------------------------------------


def test_cli_subprocess_helper_imports_the_working_tree_and_drops_inherited_keys(tmp_path: Path, monkeypatch):
    from tests.test_cli_product import _cli_env

    monkeypatch.setenv("CNA_GOVERNANCE_SIGNING_KEY", "developer-shell-secret")
    monkeypatch.setenv("PYTHONPATH", "/somewhere/else")
    env = _cli_env(tmp_path)

    assert env["PYTHONPATH"].split(os.pathsep)[0] == str(REPO_ROOT / "services" / "runtime")
    assert "CNA_GOVERNANCE_SIGNING_KEY" not in env
    assert env["CNA_TRUST_PATH"] == str(tmp_path / "trust.key")
