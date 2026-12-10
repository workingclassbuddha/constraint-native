from __future__ import annotations

import os
import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

from .schemas import PluginManifest

STRICT_NATIVE_PROTOCOL = "strict-native-json"
STRICT_NATIVE_PLUGIN_IDS = {"constraint.repo_inspector", "constraint.attack_demo"}
STRICT_RUNNER_NAME = "ConstraintNativeStrictRunner"


def locate_strict_runner(workspace_root: str | Path = ".") -> Path | None:
    env_path = os.getenv("CNA_STRICT_RUNNER_PATH")
    if env_path:
        candidate = Path(env_path).expanduser()
        if _is_executable(candidate):
            return candidate.resolve()

    root = Path(workspace_root).resolve()
    search_roots = _candidate_workspace_roots(root)
    candidates: list[Path] = []
    for search_root in search_roots:
        candidates.extend(
            [
                search_root / "apps" / "macos" / "ConstraintNative" / ".build" / "debug" / STRICT_RUNNER_NAME,
                search_root / "apps" / "macos" / "ConstraintNative" / ".build" / "release" / STRICT_RUNNER_NAME,
                search_root / "dist" / "Constraint Native.app" / "Contents" / "MacOS" / STRICT_RUNNER_NAME,
            ]
        )
    for candidate in candidates:
        if _is_executable(candidate):
            return candidate.resolve()

    for search_root in search_roots:
        build_root = search_root / "apps" / "macos" / "ConstraintNative" / ".build"
        if build_root.exists():
            for candidate in build_root.rglob(STRICT_RUNNER_NAME):
                if _is_executable(candidate):
                    return candidate.resolve()

    path_candidate = shutil.which(STRICT_RUNNER_NAME)
    if path_candidate and _is_executable(Path(path_candidate)):
        return Path(path_candidate).resolve()
    return None


def strict_runner_available(workspace_root: str | Path = ".") -> tuple[bool, str | None]:
    runner = locate_strict_runner(workspace_root)
    return runner is not None, str(runner) if runner else None


def strict_runner_allowed_reads(cwd: Path, manifest: PluginManifest, run_dir: Path, runner_path: Path) -> list[Path]:
    paths = [
        cwd,
        run_dir,
        Path(manifest.installedPath or "."),
        runner_path,
        runner_path.parent,
        Path("/usr/lib"),
        Path("/System/Library"),
        Path("/System/Volumes/Preboot/Cryptexes"),
        Path("/private/var/db"),
        Path("/dev"),
    ]
    return _normalized_paths(paths)


def probe_strict_runner(workspace_root: str | Path = ".") -> dict[str, Any]:
    root = Path(workspace_root).resolve()
    runner = locate_strict_runner(root)
    if runner is None:
        return {
            "strictRunnerAvailable": False,
            "strictRunnerPath": None,
            "strictSandboxUsable": False,
            "reason": "ConstraintNativeStrictRunner was not found; run npm run macos:build or package the app",
        }

    sandbox_exec = shutil.which("sandbox-exec")
    if sys.platform != "darwin" or sandbox_exec is None:
        return {
            "strictRunnerAvailable": True,
            "strictRunnerPath": str(runner),
            "strictSandboxUsable": False,
            "reason": "sandbox-exec unavailable on this host",
        }

    from .sandbox import PluginSandboxRunner

    sandbox = PluginSandboxRunner(root)
    with tempfile.TemporaryDirectory(prefix="cna-strict-runner-probe-") as directory:
        probe_root = Path(directory).resolve()
        workspace = probe_root / "workspace"
        run_dir = probe_root / "run"
        plugin_root = probe_root / "plugin"
        workspace.mkdir()
        run_dir.mkdir()
        plugin_root.mkdir()
        (workspace / "README.md").write_text("TODO: strict runner probe\n", encoding="utf-8")
        manifest = PluginManifest(
            id="constraint.repo_inspector",
            name="Repo Inspector",
            version="1.0.0",
            kind="tool",
            entrypoint="repo_inspector.py",
            protocol=STRICT_NATIVE_PROTOCOL,
            runtime={"executable": STRICT_RUNNER_NAME},
            permissions=["workspace.read"],
            sandbox={"mode": "strict-native-runner", "readonly": True},
            networkPolicy={"mode": "deny"},
            writePolicy={"paths": []},
            costPolicy={},
            installedPath=str(plugin_root),
        )
        payload = {
            "pluginId": manifest.id,
            "toolName": "inspect",
            "cwd": str(workspace),
            "arguments": {"path": "README.md", "pattern": "TODO"},
        }
        completed = sandbox.run(
            [str(runner)],
            json.dumps(payload),
            workspace,
            manifest,
            None,
            "strict_probe",
            10,
            compatibility_read_grant=False,
            allowed_reads=strict_runner_allowed_reads(workspace, manifest, run_dir, runner),
        )
        usable = completed.returncode == 0 and completed.report.readContainment == "strict"
        return {
            "strictRunnerAvailable": True,
            "strictRunnerPath": str(runner),
            "strictSandboxUsable": usable,
            "strictRunnerReturnCode": completed.returncode,
            "strictRunnerStderr": completed.stderr[-4000:],
            "readContainment": completed.report.readContainment,
            "compatibilityGrants": completed.report.compatibilityGrants,
            "reason": "strict native runner launched under sandbox-exec without file-read-data" if usable else "strict native runner probe failed",
        }


def _is_executable(path: Path) -> bool:
    try:
        return path.exists() and path.is_file() and os.access(path, os.X_OK)
    except OSError:
        return False


def _candidate_workspace_roots(root: Path) -> list[Path]:
    candidates = [root, Path.cwd().resolve()]
    for parent in [root, *root.parents, Path.cwd().resolve(), *Path.cwd().resolve().parents]:
        if (parent / "apps" / "macos" / "ConstraintNative" / "Package.swift").exists():
            candidates.append(parent)
            break
    seen: set[str] = set()
    unique: list[Path] = []
    for candidate in candidates:
        key = str(candidate)
        if key in seen:
            continue
        seen.add(key)
        unique.append(candidate)
    return unique


def _normalized_paths(paths: list[Path]) -> list[Path]:
    seen: set[str] = set()
    normalized: list[Path] = []
    for path in paths:
        try:
            resolved = Path(path).expanduser().resolve()
        except OSError:
            resolved = Path(path).expanduser().absolute()
        key = str(resolved)
        if key in seen:
            continue
        seen.add(key)
        normalized.append(resolved)
    return normalized
