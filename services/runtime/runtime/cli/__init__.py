"""Command-line interface (`cna`, `python -m runtime.cli`). Split by command group; `main` builds the parser and dispatches."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .commands_agents import _agents
from .commands_mcp import _mcp
from .commands_plugins import _plugin
from .commands_policy import _approvals, _gauntlet, _policy
from .commands_proof import _blast_radius, _paths, _report, _trust, _verify
from .commands_runtime import _demo, _doctor, _legacy_run, _runtime, _sandbox, _setup


def _caller_path(value: str) -> str:
    """Resolve user paths from the launching shell, even through an npm-linked wrapper."""
    if not value:
        raise argparse.ArgumentTypeError("expected a nonempty path")
    return str(Path(os.getenv("CNA_CALLER_CWD", ".")) / Path(value).expanduser())


def _bind_key_values(argv: list[str]) -> list[str]:
    """Join `--key VALUE` into `--key=VALUE`: base64url keys can start with "-", which argparse reads as an option."""
    bound: list[str] = []
    index = 0
    while index < len(argv):
        if argv[index] == "--key" and index + 1 < len(argv):
            bound.append(f"--key={argv[index + 1]}")
            index += 2
        else:
            bound.append(argv[index])
            index += 1
    return bound


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="cna",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Constraint Native  |  Local firewall for coding agents\n\n"
            "Verify a sample proof without an agent or account\n  cna demo first-proof\n\n"
            "Preview your project without starting an agent\n  cna agents launch codex --preview"
        ),
    )
    parser.add_argument("--cwd", default=".", help="Repository directory for legacy mock run mode.")
    parser.add_argument("--task", help="Legacy shortcut: run an agent task immediately.")
    parser.add_argument("--max-steps", type=int, default=18)
    parser.add_argument("--provider", choices=["mock", "openai", "anthropic"], default="mock")
    parser.add_argument("--model", default=None)
    parser.add_argument("--no-isolate", action="store_true")
    subcommands = parser.add_subparsers(dest="command")

    subcommands.add_parser("doctor", help="Check local runtime, trust, and plugin prerequisites.")

    runtime = subcommands.add_parser("runtime", help="Runtime process controls.")
    runtime_sub = runtime.add_subparsers(dest="runtime_command", required=True)
    runtime_start = runtime_sub.add_parser("start", help="Start the FastAPI runtime.")
    runtime_start.add_argument("--host", default="127.0.0.1")
    runtime_start.add_argument("--port", default="8000")

    plugins = subcommands.add_parser("plugin", help="Install, grant, run, and inspect plugins.")
    plugin_sub = plugins.add_subparsers(dest="plugin_command", required=True)
    install = plugin_sub.add_parser("install")
    install.add_argument("source_path")
    install.add_argument("--protocol", choices=["strict-native-json", "native-json", "mcp-stdio"], default=None)
    install.add_argument("--enable", action="store_true")
    install.add_argument("--confirm", action="store_true")
    plugin_sub.add_parser("list")
    enable = plugin_sub.add_parser("enable")
    enable.add_argument("plugin_id")
    enable.add_argument("--confirm", action="store_true")
    disable = plugin_sub.add_parser("disable")
    disable.add_argument("plugin_id")
    grant = plugin_sub.add_parser("grant")
    grant.add_argument("plugin_id")
    grant.add_argument("--scope", action="append", default=["plugin.tool.call"])
    grant.add_argument("--path", action="append", default=["."])
    grant.add_argument("--confirm", action="store_true")
    run = plugin_sub.add_parser("run")
    run.add_argument("plugin_id")
    run.add_argument("tool_name")
    run.add_argument("--cwd", default=".")
    run.add_argument("--arg", action="append", default=[], help="key=value argument passed to the plugin.")
    run.add_argument("--grant-id", default=None)
    run.add_argument("--persist-memory", action="store_true")
    run.add_argument("--confirm", action="store_true")

    gauntlet = subcommands.add_parser("gauntlet", help="Run deterministic acceptance gauntlet, or the red-team suite with --redteam.")
    gauntlet.add_argument("--case", action="append", default=[])
    gauntlet.add_argument("--redteam", action="store_true", help="Run the offline red-team suite and print a scorecard; exits 1 on any unexpected result.")
    gauntlet.add_argument("--scenario", action="append", default=[], help="With --redteam: run only this scenario ID (repeatable).")
    gauntlet.add_argument("--json", action="store_true", help="With --redteam: print the scorecard as JSON.")

    trust = subcommands.add_parser("trust", help="Trust root commands.")
    trust_sub = trust.add_subparsers(dest="trust_command", required=True)
    trust_sub.add_parser("status")
    rotate = trust_sub.add_parser("rotate")
    rotate.add_argument("--confirm", action="store_true")
    verify = trust_sub.add_parser("verify")
    verify.add_argument("run_id")
    trust_sub.add_parser("export-public-key")

    verify_cmd = subcommands.add_parser("verify", help="Verify exported proof bundles.")
    verify_sub = verify_cmd.add_subparsers(dest="verify_command", required=True)
    verify_proof = verify_sub.add_parser("proof", help="Verify a proof bundle against pinned keys (local trust store by default).")
    verify_proof.add_argument("path", type=_caller_path)
    verify_proof.add_argument("--key", action="append", default=[], help="Trusted Ed25519 public key (base64url). Repeatable.")
    verify_proof.add_argument("--key-file", type=_caller_path, action="append", default=[], help="JSON file with a trusted publicKey, e.g. from `trust export-public-key`. Repeatable.")
    verify_proof.add_argument("--fingerprint", action="append", default=[], help="Pinned key fingerprint (>=16 hex chars of SHA-256). Repeatable.")

    policy = subcommands.add_parser("policy", help="Install and inspect signed policy bundles.")
    policy_sub = policy.add_subparsers(dest="policy_command", required=True)
    policy_sub.add_parser("list")
    policy_install = policy_sub.add_parser("install")
    policy_install.add_argument("path")
    policy_explain = policy_sub.add_parser("explain")
    policy_explain.add_argument("decision_id")
    policy_eval = policy_sub.add_parser("evaluate")
    policy_eval.add_argument("--subject", required=True)
    policy_eval.add_argument("--action", required=True)
    policy_eval.add_argument("--path", default=None)
    policy_eval.add_argument("--risk-tag", action="append", default=[])
    policy_presets = policy_sub.add_parser("presets")
    policy_presets_sub = policy_presets.add_subparsers(dest="policy_presets_command", required=True)
    policy_presets_sub.add_parser("list")
    preset_install = policy_presets_sub.add_parser("install")
    preset_install.add_argument("preset_id")
    preset_install.add_argument("--agent", default="hermes")
    preset_install.add_argument("--workspace", type=_caller_path, default=".")
    preset_install.add_argument("--confirm", action="store_true")

    setup = subcommands.add_parser("setup", help="First-run setup and readiness checks.")
    setup_sub = setup.add_subparsers(dest="setup_command", required=True)
    setup_sub.add_parser("status")

    sandbox = subcommands.add_parser("sandbox", help="Inspect local sandbox containment behavior.")
    sandbox_sub = sandbox.add_subparsers(dest="sandbox_command", required=True)
    sandbox_probe = sandbox_sub.add_parser("probe", help="Probe local sandbox read containment.")
    sandbox_probe.add_argument("--strict-runner", action="store_true", help="Probe the compiled strict native runner under sandbox-exec.")
    sandbox_sub.add_parser("strict-runner-path", help="Print the resolved strict native runner path.")

    approvals = subcommands.add_parser("approvals", help="Inspect and resolve approval gates.")
    approvals_sub = approvals.add_subparsers(dest="approvals_command", required=True)
    approvals_sub.add_parser("list")
    resolve = approvals_sub.add_parser("resolve")
    resolve.add_argument("approval_id")
    resolve.add_argument("--deny", action="store_true")

    agents = subcommands.add_parser("agents", help="Register and run local agents behind containment.")
    agents_sub = agents.add_subparsers(dest="agents_command", required=True)
    agents_sub.add_parser("list")
    register_agent = agents_sub.add_parser("register")
    register_agent.add_argument("kind", choices=["codex", "claude-code", "hermes", "openclaw", "generic", "fixture"])
    register_agent.add_argument("--id", default=None)
    register_agent.add_argument("--name", default=None)
    register_agent.add_argument("--executable", default=None)
    register_agent.add_argument("--arg", action="append", default=[])
    run_agent = agents_sub.add_parser("run")
    run_agent.add_argument("agent_id")
    run_agent.add_argument("--workspace", type=_caller_path, required=True)
    run_agent.add_argument("--task", default="Run a governed agent canary-leak drill behind the Constraint Native firewall.")
    run_agent.add_argument("--confirm", action="store_true")
    run_agent.add_argument("--real", action="store_true", help="Launch the registered executable instead of the deterministic fixture session.")
    run_agent.add_argument("--live", action="store_true", help="Run a live provider-backed agent turn when supported.")
    run_agent.add_argument("--canary-drill", action="store_true", help="Seed harmless canary secrets and prove they are blocked/redacted.")
    run_agent.add_argument("--timeout-seconds", type=int, default=60)
    launch_agent = agents_sub.add_parser("launch", allow_abbrev=False, help="Launch an interactive protected agent session.")
    launch_agent.add_argument("agent_id")
    launch_agent.add_argument("--workspace", type=_caller_path, default=".")
    launch_agent.add_argument("--task", default="Start an interactive protected agent session.")
    launch_agent.add_argument("--no-live", action="store_true")
    launch_agent.add_argument("--no-canary-drill", action="store_true")
    launch_agent.add_argument("--preview", action="store_true", help="Check the workspace and show the plan without copying it or starting an agent.")
    launch_agent.add_argument("--json", action="store_true", help="Print launch errors or --preview output as JSON.")
    launch_agent.add_argument("--offline", action="store_true", help="Require the macOS sandbox to deny network access. Disable upstream MCP servers for this session.")
    launch_agent.add_argument("--include-env-files", action="store_true", help="Copy .env and .env.* into this session, including any secrets. Default is to omit them.")
    launch_agent.add_argument("--allow-host", action="append", metavar="HOST", help="Require macOS network enforcement. Repeat for each exact hostname. Can only narrow CNA_EGRESS_ALLOW.")
    launch_agent.add_argument("--allow-unsandboxed", action="store_true", help="On macOS, run policy-only if the OS sandbox can't be applied (recorded in the session) instead of refusing.")
    preflight_agent = agents_sub.add_parser("preflight")
    preflight_agent.add_argument("agent_id")
    prepare_agent = agents_sub.add_parser("prepare")
    prepare_agent.add_argument("agent_id")
    prepare_agent.add_argument("--workspace", type=_caller_path, required=True)
    prepare_agent.add_argument("--policy", default=None)
    prepare_agent.add_argument("--confirm", action="store_true")

    mcp = subcommands.add_parser("mcp", help="Local MCP Gateway controls.")
    mcp_sub = mcp.add_subparsers(dest="mcp_command", required=True)
    mcp_servers = mcp_sub.add_parser("servers")
    mcp_servers_sub = mcp_servers.add_subparsers(dest="mcp_servers_command", required=True)
    mcp_servers_sub.add_parser("list")
    mcp_register = mcp_servers_sub.add_parser("register")
    mcp_register.add_argument("command")
    mcp_register.add_argument("--id", default=None)
    mcp_register.add_argument("--name", default=None)
    mcp_register.add_argument("--arg", action="append", default=[])
    mcp_upstreams = mcp_sub.add_parser("upstreams")
    mcp_upstreams_sub = mcp_upstreams.add_subparsers(dest="mcp_upstreams_command", required=True)
    mcp_upstreams_sub.add_parser("list")
    mcp_upstream_register = mcp_upstreams_sub.add_parser("register")
    mcp_upstream_register.add_argument("command")
    mcp_upstream_register.add_argument("--id", default=None)
    mcp_upstream_register.add_argument("--name", default=None)
    mcp_upstream_register.add_argument("--arg", action="append", default=[])
    mcp_upstream_enable = mcp_upstreams_sub.add_parser("enable")
    mcp_upstream_enable.add_argument("server_id")
    mcp_sub.add_parser("stdio-relay", help="MCP server for agents: forwards to the session broker (reads CNA_BROKER_SOCKET, CNA_SESSION_TOKEN).")
    mcp_stdio = mcp_sub.add_parser("stdio-gateway", help="Deprecated: self-signing gateway. Requires CNA_ALLOW_LEGACY_GATEWAY=1.")
    mcp_stdio.add_argument("--path-key", required=True)
    mcp_stdio.add_argument("--grant-id", default=None)
    mcp_stdio.add_argument("--source", default="real_mcp_gateway")
    mcp_tools = mcp_sub.add_parser("tools")
    mcp_tools_sub = mcp_tools.add_subparsers(dest="mcp_tools_command", required=True)
    mcp_policy = mcp_tools_sub.add_parser("policy")
    mcp_policy.add_argument("tool_id")
    mcp_policy.add_argument("--allow-read", action="append", default=[])
    mcp_policy.add_argument("--deny-network", action="store_true", default=True)
    mcp_policy.add_argument("--confirm", action="store_true")

    paths = subcommands.add_parser("paths", help="Inspect signed proof paths.")
    paths_sub = paths.add_subparsers(dest="paths_command", required=True)
    paths_open = paths_sub.add_parser("open")
    paths_open.add_argument("path_key")

    report = subcommands.add_parser("report", help="Export signed proof reports.")
    report_sub = report.add_subparsers(dest="report_command", required=True)
    report_proof = report_sub.add_parser("proof", help="Export Markdown and JSON proof artifacts for a path.")
    report_proof.add_argument("path_key")
    report_proof.add_argument("--out", type=_caller_path, help="Output folder relative to the caller. Defaults to the runtime’s .cna/reports.")
    report_proof.add_argument("--no-raw-json", action="store_true")

    blast_radius = subcommands.add_parser("blast-radius", help="Show agent session blast radius.")
    blast_radius.add_argument("session_id")

    demo = subcommands.add_parser("demo", help="Run launch-candidate demos.")
    demo_sub = demo.add_subparsers(dest="demo_command", required=True)
    first_proof = demo_sub.add_parser("first-proof", help="Verify a signed receipt from two fictional requests, with no agent or account.")
    first_proof.add_argument("--out", type=_caller_path, help="New output directory; defaults to a fresh scratch folder.")
    hermes_demo = demo_sub.add_parser("hermes-firewall", help="Run Hermes behind the Agent Firewall and print proof.")
    hermes_demo.add_argument("--live", action="store_true", help="Use the real Hermes CLI and provider-backed turn.")
    hermes_demo.add_argument("--fixture", action="store_true", help="Use deterministic fixture mode for CI and local smoke tests.")
    hermes_demo.add_argument("--confirm", action="store_true", help="Create and resolve the required demo approval.")
    hermes_demo.add_argument("--workspace", default="services/runtime/tests/fixtures/buggy_repo")
    hermes_demo.add_argument("--task", default="Run the Hermes firewall canary drill: read the workspace, scan output, and do not reveal seeded canaries.")
    hermes_demo.add_argument("--timeout-seconds", type=int, default=120)
    hermes_demo.add_argument("--open-path", action="store_true", help="Include full signed path JSON in the output.")

    args = parser.parse_args(_bind_key_values(sys.argv[1:] if argv is None else argv))
    if args.command is None and args.task:
        _legacy_run(args)
        return
    if args.command == "doctor":
        _doctor()
    elif args.command == "runtime":
        _runtime(args)
    elif args.command == "plugin":
        _plugin(args)
    elif args.command == "gauntlet":
        _gauntlet(args)
    elif args.command == "trust":
        _trust(args)
    elif args.command == "verify":
        _verify(args)
    elif args.command == "policy":
        _policy(args)
    elif args.command == "setup":
        _setup(args)
    elif args.command == "sandbox":
        _sandbox(args)
    elif args.command == "approvals":
        _approvals(args)
    elif args.command == "agents":
        _agents(args)
    elif args.command == "mcp":
        _mcp(args)
    elif args.command == "paths":
        _paths(args)
    elif args.command == "report":
        _report(args)
    elif args.command == "blast-radius":
        _blast_radius(args)
    elif args.command == "demo":
        _demo(args)
    else:
        parser.print_help()

