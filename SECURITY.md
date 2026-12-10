# Security Policy

Constraint Native is a local-first Agent Firewall and MCP Security Gateway for coding agents. Security reports are welcome and should be handled privately before public disclosure.

## Supported Versions

Constraint Native is currently pre-1.0 alpha software. Security fixes are made against the current `main` branch until versioned releases begin.

## Reporting Vulnerabilities

Please do not open public issues for vulnerabilities.

Report security issues privately through GitHub's private vulnerability reporting: open the repository's
**Security** tab and choose **Report a vulnerability**.

Include:

- affected version or commit
- operating system and architecture
- reproduction steps
- expected and actual behavior
- any logs, proof bundles, or path events needed to understand the issue

We aim to acknowledge reports within 72 hours, confirm scope as quickly as possible, and coordinate disclosure after a fix or mitigation is available.

## Scope

In scope:

- managed agent launch containment
- MCP gateway policy bypasses
- local API authentication and token handling
- proof signing, export, and verification failures
- quarantine or redaction bypasses for prompt injection or secret-shaped output
- plugin sandboxing and approval bypasses

Out of scope:

- vulnerabilities in upstream coding agents or MCP servers unless Constraint Native makes them worse
- already-running external applications that were not launched through Constraint Native
- social engineering, phishing, or physical access attacks
- denial-of-service reports without a containment or privilege boundary impact

## Security Boundaries

Constraint Native does not claim perfect isolation for arbitrary already-running external apps. Full containment applies to managed agent sessions launched by Constraint Native with generated homes/configs, capsule workspaces, gateway-routed tools, and policy enforcement.

See [docs/security-boundaries.md](docs/security-boundaries.md) for the current alpha boundary model and known limitations.
