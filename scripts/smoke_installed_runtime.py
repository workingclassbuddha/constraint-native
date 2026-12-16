"""Smoke a wheel-only runtime or an actual macOS app bundle without opening the GUI."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from check_runtime_lock import ROOT, check
from packaging.utils import canonicalize_name
from packaging.version import Version

LOCK_NAME = "requirements-runtime.lock"


def smoke(app: Path | None) -> None:
    runtime = ROOT / "services" / "runtime"
    pins = check(runtime)
    with tempfile.TemporaryDirectory(prefix="cna-installed-smoke-") as folder:
        work = Path(folder)
        home = work / "home"
        home.mkdir()
        if app is not None:
            resources = app.resolve() / "Contents" / "Resources"
            packaged = resources / "services" / "runtime"
            for name in (LOCK_NAME, "pyproject.toml"):
                if (packaged / name).read_bytes() != (runtime / name).read_bytes():
                    raise ValueError(f"Bundled {name} differs from the reviewed source")
            if any(not (app / "Contents" / "MacOS" / name).is_file() for name in ("ConstraintNative", "ConstraintNativeStrictRunner")):
                raise ValueError("App or strict-runner executable missing from bundle")
            subprocess.run(
                [str(resources / "install-runtime.sh")],
                cwd=work,
                env={"PATH": os.environ["PATH"], "HOME": str(home), "CNA_PYTHON": sys.executable, "CNA_RUNTIME_HOME": str(home / "runtime")},
                check=True,
            )
            install = home / "runtime"
            runtime = install / "services" / "runtime"
            python = install / ".venv" / "bin" / "python"
            cli = [str(install / "bin" / "constraint-native")]
        else:
            install = home / "runtime"
            subprocess.run([sys.executable, "-m", "venv", str(install)], check=True)
            python = install / "bin" / "python"
            cli = [str(python), "-m", "runtime.cli"]
            subprocess.run(
                [str(python), "-m", "pip", "install", "--disable-pip-version-check", "--require-virtualenv",
                 "--only-binary=:all:", "--no-deps", "-r", str(runtime / LOCK_NAME)],
                check=True,
            )

        # Do not inherit provider keys, connection settings, signing keys or application state.
        env = {
            "PATH": os.environ["PATH"], "HOME": str(home), "PYTHONPATH": str(runtime),
            "PYTHONDONTWRITEBYTECODE": "1", "CNA_PYTHON": str(python), "CNA_TRUST_BACKEND": "file",
            "CNA_STATE_DIR": str(home / "state"), "CNA_TRUST_PATH": str(home / "trust" / "signer.key"),
            "CNA_SQLITE_PATH": str(home / "state" / "runtime.sqlite3"), "CNA_WORKSPACE_ROOT": str(work),
        }

        def run(*args: str, environ: dict[str, str] | None = None, capture: bool = False) -> str:
            completed = subprocess.run(
                args, cwd=work, env=env if environ is None else environ,
                stdout=subprocess.PIPE if capture else None, check=True, text=True,
            )
            return completed.stdout or ""

        run(str(python), "-m", "pip", "check")
        # pip check detects transitive problems. Compare installed metadata to the
        # reviewed pins too, including any unexpected unpinned dependency.
        installed = json.loads(run(str(python), "-m", "pip", "list", "--format=json", capture=True))
        distributions = {canonicalize_name(item["name"]): Version(item["version"]) for item in installed}
        if any(distributions.get(name) != version for name, version in pins.items()):
            raise ValueError("Installed wheel versions differ from the reviewed runtime pins")
        if unexpected := distributions.keys() - pins.keys() - {"pip", "setuptools"}:
            raise ValueError(f"Unexpected unpinned wheel(s): {', '.join(sorted(unexpected))}")

        run(str(python), "-c", """
from runtime.api import app
from runtime.schemas import PathEvent
from runtime.storage import RunStore
assert app is not None
RunStore().append_path_event(PathEvent(
    runId="package-smoke", sequence=1, type="policy_decision",
    subject="package-smoke", action="fixture-record"))
""")
        # Obtain the public trust root independently, before opening the bundle.
        root = json.loads(run(*cli, "trust", "export-public-key", capture=True))
        reports = work / "reports"
        run(*cli, "report", "proof", "package-smoke", "--out", str(reports), capture=True)
        bundle = reports / "package-smoke"

        verifier = env | {
            "CNA_STATE_DIR": str(home / "verifier-state"),
            "CNA_TRUST_PATH": str(home / "verifier-trust" / "unused.key"),
            "CNA_SQLITE_PATH": str(home / "verifier-state" / "unused.sqlite3"),
        }
        result = json.loads(run(*cli, "verify", "proof", str(bundle), "--fingerprint", root["fingerprint"],
                                environ=verifier, capture=True))
        expected_files = {file.name for file in bundle.iterdir()}
        if not (result["valid"] and result["complete"] and result["publicVerifiable"]
                and "report.md" in expected_files and set(result["verifiedFiles"]) == expected_files):
            raise ValueError(f"Fixture proof did not verify all exported files: {result.get('reason')}")

        mode = "macOS bundled installer" if app is not None else "clean wheel-only lock"
        print(f"{mode}: cryptography {pins['cryptography']}; all {len(pins)} pins verified; signed fixture verified against the independently captured fingerprint.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", type=Path, help="Run the installer and CLI from this built .app; omit for a portable lock smoke.")
    args = parser.parse_args()
    try:
        smoke(args.app)
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Installed runtime smoke failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
