"""Runtime, sandbox, setup, doctor and demo commands."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from ..agent import AgentRuntime
from ..agents import AGENT_EXECUTABLE_ENV_VARS, AgentGatewayError
from ..approvals import ApprovalRequired, approval_required_response
from ..schemas import (
    AgentBudget,
    HermesFirewallDemoRequest,
    ProviderConfig,
    RunRequest,
)
from ..storage import RunStore
from ..trust import TrustStore
from ..demos import HermesFirewallDemoRunner
from ..sandbox import probe_sandbox_read_containment
from ..strict_runner import locate_strict_runner
from ..setup_status import build_setup_status




def _legacy_run(args: argparse.Namespace) -> None:
    request = RunRequest(
        task=args.task,
        cwd=args.cwd,
        provider=args.provider,
        providerConfig=ProviderConfig(provider=args.provider, model=args.model, live=args.provider != "mock"),
        isolatedWorkspace=not args.no_isolate,
        budget=AgentBudget(maxSteps=args.max_steps, remainingSteps=args.max_steps),
    )
    response = AgentRuntime().run(request)
    print(json.dumps(response.model_dump(mode="json", by_alias=True), indent=2))



def _doctor() -> None:
    store = RunStore()
    trust = TrustStore().load_or_create()
    demo_plugin = Path("plugins/repo-inspector/plugin.json").resolve()
    payload = {
        "sqlite": str(store.path),
        "schema": store.schema_metadata(),
        "runtimeSidecar": {
            "api": str(Path("services/runtime/runtime/api.py").resolve()),
            "present": Path("services/runtime/runtime/api.py").exists(),
            "launcher": str(Path("scripts/cna_python.sh").resolve()),
            "launcherPresent": Path("scripts/cna_python.sh").exists(),
        },
        "sandbox": {
            "sandboxExec": shutil.which("sandbox-exec"),
            "available": shutil.which("sandbox-exec") is not None,
        },
        "agents": {
            "hermes": os.getenv(AGENT_EXECUTABLE_ENV_VARS["hermes"]) or shutil.which("hermes"),
            "claudeCode": os.getenv(AGENT_EXECUTABLE_ENV_VARS["claude"]) or shutil.which("claude"),
            "codexCli": os.getenv(AGENT_EXECUTABLE_ENV_VARS["codex"]) or shutil.which("codex"),
            "openclaw": os.getenv(AGENT_EXECUTABLE_ENV_VARS["openclaw"]) or shutil.which("openclaw"),
        },
        "trust": {
            "backend": trust.backend,
            "service": trust.service,
            "account": trust.account,
            "initialized": trust.initialized,
            "fingerprint": trust.fingerprint,
            "signingAlgorithm": "ed25519" if trust.public_key else "legacy_hmac",
            "publicKey": trust.public_key,
            "legacyKeyPresent": trust.key is not None,
        },
        "demoPlugin": str(demo_plugin),
        "demoPluginPresent": demo_plugin.exists(),
        "python": sys.executable,
    }
    print(json.dumps(payload, indent=2))



def _runtime(args: argparse.Namespace) -> None:
    if args.runtime_command == "start":
        subprocess.run(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "runtime.api:app",
                "--app-dir",
                "services/runtime",
                "--host",
                args.host,
                "--port",
                str(args.port),
            ],
            check=False,
        )



def _sandbox(args: argparse.Namespace) -> None:
    if args.sandbox_command == "probe":
        payload = probe_sandbox_read_containment(strict_runner=args.strict_runner)
        print(json.dumps(payload, indent=2))
        if args.strict_runner and sys.platform == "darwin" and not payload.get("strictSandboxUsable"):
            raise SystemExit(1)
    elif args.sandbox_command == "strict-runner-path":
        runner = locate_strict_runner()
        if runner is None:
            print(json.dumps({"strictRunnerAvailable": False, "strictRunnerPath": None}, indent=2))
            raise SystemExit(1 if sys.platform == "darwin" else 0)
        print(json.dumps({"strictRunnerAvailable": True, "strictRunnerPath": str(runner)}, indent=2))



def _setup(args: argparse.Namespace) -> None:
    if args.setup_command == "status":
        store = RunStore()
        print(json.dumps(build_setup_status(store).model_dump(mode="json", by_alias=True), indent=2))



def _demo(args: argparse.Namespace) -> None:
    if args.demo_command == "first-proof":
        from subprocess import TimeoutExpired

        from ..first_proof import demo

        try:
            demo(Path(args.out) if args.out is not None else None)
        except (OSError, ValueError, RuntimeError, TimeoutExpired) as exc:
            raise SystemExit(f"Proof demo failed: {exc}") from exc
        return
    if args.demo_command != "hermes-firewall":
        raise SystemExit(f"unknown demo: {args.demo_command}")
    if args.live and args.fixture:
        print(json.dumps({"ok": False, "errorCode": "invalid_args", "typedError": "choose either --live or --fixture, not both"}, indent=2))
        raise SystemExit(1)
    fixture = args.fixture or not args.live
    store = RunStore()
    runner = HermesFirewallDemoRunner(store=store)
    try:
        result = runner.run(
            HermesFirewallDemoRequest(
                confirmDemo=args.confirm,
                fixture=fixture,
                live=args.live,
                workspace=args.workspace,
                task=args.task,
                timeoutSeconds=args.timeout_seconds,
                openPath=args.open_path,
            )
        )
        payload = result.model_dump(mode="json", by_alias=True)
        if args.open_path:
            path = store.load_path(result.pathKey)
            payload["path"] = path.model_dump(mode="json", by_alias=True) if path else None
        print(json.dumps(payload, indent=2))
    except ApprovalRequired as exc:
        print(json.dumps(approval_required_response(exc.approval).model_dump(mode="json", by_alias=True), indent=2))
        raise SystemExit(2) from exc
    except AgentGatewayError as exc:
        print(json.dumps({"ok": False, "errorCode": "agent_error", "typedError": str(exc)}, indent=2))
        raise SystemExit(1) from exc

