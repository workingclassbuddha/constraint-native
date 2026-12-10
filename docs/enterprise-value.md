# Enterprise Value

Constraint Native is the local Agent Firewall and Safety Kernel for teams that want Claude Code, Codex CLI, Hermes, OpenClaw, and MCP tools in real repositories without turning every laptop into an unaudited automation endpoint.

## What Teams Get

- **Repo protection:** agents run in managed capsules with explicit file scope, sandbox reports, blocked path escapes, and a blast-radius summary of reads, writes, denied writes, and denied network.
- **Secret protection:** canaries and centralized scanners catch leaked secret-shaped content before it reaches downstream context, memory, reports, or a proof surface.
- **MCP governance:** every MCP tool sits behind a local gateway with inventory hashes, schema checks, path policy, grants, budgets, timeouts, taint scanning, and signed invocation logs.
- **Auditability:** each launch, approval, grant, policy decision, tool call, sandbox decision, output quarantine, OTel mapping, and shutdown becomes a signed path event.
- **Publicly verifiable replay:** incident review starts with a plain-English verdict, then drills into raw JSON, Ed25519 signatures, previous-signature links, trust fingerprint, policy rule IDs, sandbox evidence, and OTel spans.
- **Offline proof bundles:** teams can export `report.md`, `path.json`, `summary.json`, `policy-bundle.json`, `verification-key.json`, and `manifest.json`, then verify the bundle without the private signing key.

## Where It Beats Generic Observability

Observability tells you what an agent did after the fact. Constraint Native sits in the execution path: it launches the agent, constrains the workspace, brokers the tools, blocks unsafe actions, and produces a replayable proof path that can be verified offline.

## Why Safety Kernel Matters

The product is not only a dashboard around agent activity. It is the local enforcement layer that turns agent behavior into verifiable evidence:

- every policy decision records which engine and rule allowed or denied it (capability grant, MCP tool policy, or a signed JSON policy bundle rule)
- Ed25519 proof signatures let auditors verify exported paths without local trust-store access
- secret redaction spans show what was removed without persisting the raw sensitive value
- sandbox evidence records the profile digest, mode, allowed paths, and denial reason
- legacy HMAC records stay readable while new proofs become publicly verifiable

## Where Full Containment Applies

Full containment applies to sessions launched by Constraint Native with a managed home/config, scrubbed environment, governed workspace, and gateway-only tool routing. Already-running external apps or gateways can be observed or mediated, but they are not called fully contained until Constraint Native owns their launch boundary.

## Buyer Wedge

The first high-value wedge is engineering organizations adopting local coding agents. The buyer pain is not model quality; it is uncontrolled local authority. Constraint Native gives security, platform, and developer-experience teams a local policy layer that lets useful agent work continue while proving what was allowed, what was blocked, and why.
