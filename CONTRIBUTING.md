# Contributing

Thanks for looking. Constraint Native is alpha, so issues and small, focused pull requests are the most useful.

## Reporting

- **Security problems:** report them privately (Security → Report a vulnerability). See [SECURITY.md](SECURITY.md).
  Please don't open a public issue for a vulnerability.
- **An attack the red-team suite doesn't cover:** open a "New attack" issue. These are especially welcome.
- **Bugs:** open a "Bug report" issue with your OS, agent, and the command you ran.

## Development setup

macOS on Apple silicon (Linux works policy-only), Python 3.11+, Node 22+, Xcode command line tools.

```bash
npm install
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -e "services/runtime[dev]"
```

## Before you open a pull request

```bash
npm run launch:check      # lint, type checks, tests, gauntlet, red-team suite
npm run release:check     # everything above plus the macOS app tests, strict probe, proof smoke and packaging
```

Keep changes small and say in the description what you changed and how you tested it. Changes that weaken a
boundary (sandbox, policy, signing, key handling) need a test that shows the boundary still holds. New attacks
belong in `services/runtime/runtime/redteam/scenarios.py` with an expected verdict.

By contributing you agree that your contribution is licensed under the Apache License 2.0.
