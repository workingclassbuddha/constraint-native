# Your first proof, without an account

**Two requests, the same file. The example policy allows a read and denies a write. Can you verify both decisions without trusting a screenshot or using the signer's private key?**

This five-minute walkthrough uses the real policy evaluator, event signer and CLI verifier with fictional requests. No coding agent or model runs. No API key, Node, Xcode, running server or app installation is needed. The initial dependency install needs internet; the proof does not. Use Python 3.11 or newer.

## 1. Run it from the project root

After cloning the repository, run

```sh
./quickstart
```

This creates a local `.venv` if needed, installs the pinned packages there and runs the demo. An existing `.venv` is reused without changing installed packages. Once the demo succeeds, the last step prints a preview command you can try later.

**Already installed?** Run `./bin/constraint-native demo first-proof` from the checkout or `cna demo first-proof` with the installed runtime.

<details>
<summary>Install and run the demo manually in a fresh checkout</summary>

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --no-deps -r services/runtime/requirements-runtime.lock
.venv/bin/python -m pip check
./bin/constraint-native demo first-proof
```

</details>

The demo uses a disposable local signer, database and verification state, then removes them. It saves the public key, the report and signed evidence in a separate scratch folder, and prints where to find them. Use `--out /path/to/new-folder` to keep the result somewhere specific. It won't overwrite a folder.

## 2. Read what the policy decided

```text
ALLOW  workspace.read   allow-governed-read
DENY   workspace.write  deny-write-default
Two signed trial decisions verified. Neither request was executed.
```

Open the printed `report.md` to see the two decisions and their rule explanations. `path.json` contains the event records. Both requests name a fictional `README.md`: no file was opened or modified. “Policy blocked” in this example is a decision, not a measured OS block. The “Stored event chain” line describes the chain before export. To see whether the finished bundle is sealed and which files it authenticates, use the verifier below.

## 3. Check the evidence independently

The command prints a fingerprint obtained directly from this demo's signer **before** it opened the proof. Copy the verifier command it prints; it uses the same Python installation as the demo. It should report:

- `valid: true`, `keyPinned: true`, `checkedEvents: 2`.
- `complete: true`: the exported seal covers this snapshot, including the event count.
- `verifiedFiles`: six named files, including `path.json`, `report.md` and `manifest.json`.

The walkthrough itself already does this check from a separate empty trust store. For someone else's proof, get the trusted fingerprint or public key separately from them. A key found inside an untrusted bundle does not establish who signed it.

**What you just proved:** the runtime evaluated two toy requests, recorded the decisions, and the receipt matches the signer you pinned. This did not prove that a live agent was confined or that every action would be recorded. Installed agents, provider traffic, unmediated tools and macOS enforcement carry different [security boundaries](security-boundaries.md).
