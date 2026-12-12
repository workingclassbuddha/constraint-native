"""Agent commands, including launching interactive sessions."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
from dataclasses import asdict

from ..agents import AgentGateway, AgentGatewayError
from ..approvals import ApprovalRequired, approval_required_response, approve_immediately
from ..schemas import (
    AgentContainmentPolicy,
    AgentPrepareRequest,
    AgentRegisterRequest,
    AgentRunProfile,
    AgentStatus,
    InteractiveAgentStartRequest,
)




def _agents(args: argparse.Namespace) -> None:
    gateway = AgentGateway()
    store = gateway.store
    try:
        if args.agents_command == "list":
            print(json.dumps([agent.model_dump(mode="json", by_alias=True) for agent in gateway.list_agents()], indent=2))
        elif args.agents_command == "register":
            request = AgentRegisterRequest(
                kind=args.kind,
                agentId=args.id,
                name=args.name,
                executable=args.executable,
                arguments=args.arg,
            )
            agent = gateway.register_agent(request)
            print(json.dumps(agent.model_dump(mode="json", by_alias=True), indent=2))
        elif args.agents_command == "preflight":
            print(json.dumps(gateway.preflight(args.agent_id).model_dump(mode="json", by_alias=True), indent=2))
        elif args.agents_command == "prepare":
            result = gateway.prepare_agent(
                args.agent_id,
                AgentPrepareRequest(
                    workspace=args.workspace,
                    policyPresetId=args.policy,
                    confirm=args.confirm,
                ),
            )
            print(json.dumps(result.model_dump(mode="json", by_alias=True), indent=2))
        elif args.agents_command == "launch":
            _launch_interactive_agent(gateway, args)
        elif args.agents_command == "run":
            approval_id = None
            normalized_agent_id = args.agent_id
            if args.agent_id in {"codex", "codex-cli"}:
                normalized_agent_id = "codex-cli"
            elif args.agent_id in {"hermes", "hermes-cli"}:
                normalized_agent_id = "hermes"
            elif args.agent_id in {"claude", "claude-code"}:
                normalized_agent_id = "claude-code"
            elif args.agent_id in {"openclaw", "openclaw-gateway"}:
                normalized_agent_id = "openclaw"
            agent = store.load_agent_manifest(normalized_agent_id)
            if agent is None and args.agent_id in {"codex", "codex-cli"}:
                agent = gateway.ensure_codex_agent()
            if agent is None and args.agent_id in {"hermes", "hermes-cli"}:
                agent = gateway.ensure_hermes_agent()
            if agent is None and args.agent_id in {"claude", "claude-code"}:
                agent = gateway.ensure_claude_agent()
            if agent is None and args.agent_id in {"openclaw", "openclaw-gateway"}:
                agent = gateway.ensure_openclaw_agent()
            if args.confirm and agent is not None:
                approval_id = approve_immediately(
                    store,
                    f"agent:{agent.agentId}",
                    "agent.run",
                    f"Run {agent.name} inside full containment",
                    ["agent", "containment", "mcp"],
                ).approvalId
            result = gateway.run_agent(
                args.agent_id,
                AgentRunProfile(
                    workspace=args.workspace,
                    task=args.task,
                    policy=AgentContainmentPolicy(timeoutSeconds=args.timeout_seconds),
                    approvalId=approval_id,
                    useFixtureAgent=not (args.real or args.live),
                    useLiveModel=args.live,
                    canaryDrill=args.canary_drill,
                ),
            )
            print(json.dumps(result.model_dump(mode="json", by_alias=True), indent=2))
    except ApprovalRequired as exc:
        print(json.dumps(approval_required_response(exc.approval).model_dump(mode="json", by_alias=True), indent=2))
        raise SystemExit(2) from exc
    except AgentGatewayError as exc:
        if args.agents_command == "launch" and not getattr(args, "json", False):
            # A person typed this: say what went wrong and what to do, without the JSON wrapper.
            print(f"constraint-native: {_plain_error(str(exc))}", file=sys.stderr)
            raise SystemExit(1) from exc
        print(json.dumps({"ok": False, "errorCode": "agent_error", "typedError": str(exc)}, indent=2))
        raise SystemExit(1) from exc


def _plain_error(message: str) -> str:
    """Drop a leading machine code such as ``workspace_symlink_rejected:`` from an error meant for a person."""
    return re.sub(r"^[a-z]+(?:_[a-z]+)+: ", "", message)



def _launch_interactive_agent(gateway: AgentGateway, args: argparse.Namespace) -> None:
    agent_id = args.agent_id
    if agent_id in {"hermes", "hermes-cli"}:
        os.environ.setdefault("CNA_ENABLE_LIVE_HERMES", "1")
    elif agent_id in {"codex", "codex-cli"}:
        os.environ.setdefault("CNA_ENABLE_LIVE_CODEX", "1")
    elif agent_id in {"claude", "claude-code"}:
        os.environ.setdefault("CNA_ENABLE_LIVE_CLAUDE", "1")
    elif agent_id in {"openclaw"}:
        os.environ.setdefault("CNA_ENABLE_LIVE_OPENCLAW", "1")
    request = InteractiveAgentStartRequest(
        workspace=args.workspace,
        task=args.task,
        useLiveModel=not args.no_live,
        canaryDrill=not args.no_canary_drill,
        allowUnsandboxed=args.allow_unsandboxed,
        allowedHosts=args.allow_host,
        offline=args.offline,
        includeEnvFiles=args.include_env_files,
    )
    if args.preview:
        preview = gateway.preview_interactive_session(agent_id, request)
        print(json.dumps(asdict(preview), indent=2) if args.json else preview.describe())
        if not preview.executableFound:
            raise SystemExit(1)
        return
    if sys.stdin.isatty() and sys.stdout.isatty():
        gateway.run_attached_interactive_session(agent_id, request)
        return
    result = gateway.start_interactive_session(agent_id, request)
    session_id = result.session.sessionId
    print(f"Protected {result.session.agentId} session started: {session_id}", flush=True)
    print(f"Capsule workspace: {result.session.capsulePath}", flush=True)
    cursor = 0
    stopped = threading.Event()

    def pump_output() -> None:
        nonlocal cursor
        while not stopped.is_set():
            try:
                events = gateway.interactive_output_after(session_id, cursor)
            except AgentGatewayError:
                break
            for event in events:
                cursor = max(cursor, event.sequence)
                sys.stdout.write(event.text)
                sys.stdout.flush()
            if gateway.interactive_session_result(session_id).session.status != AgentStatus.RUNNING:
                break
            time.sleep(0.1)

    thread = threading.Thread(target=pump_output, daemon=True)
    thread.start()
    if not sys.stdin.isatty():
        time.sleep(0.5)
        for event in gateway.interactive_output_after(session_id, cursor):
            sys.stdout.write(event.text)
            sys.stdout.flush()
        print("\nNo interactive terminal stdin detected; session left running for the app/stream API.", flush=True)
        return
    try:
        for line in sys.stdin:
            gateway.send_interactive_input(session_id, line)
    except KeyboardInterrupt:
        pass
    finally:
        stopped.set()
        gateway.stop_interactive_session(session_id)
        thread.join(timeout=1)

