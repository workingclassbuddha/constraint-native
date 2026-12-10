from __future__ import annotations

import os
import signal
import shutil
import subprocess
import sys
import time
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .schemas import CapabilityGrant, PluginManifest, SandboxReport
from .signing import sha256_text

MAX_TAIL = 24000


@dataclass(frozen=True)
class SandboxRunResult:
    returncode: int | None
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool
    report: SandboxReport


class PluginSandboxRunner:
    def __init__(self, workspace_root: str | Path = ".") -> None:
        self.workspace_root = Path(workspace_root).resolve()

    def run(
        self,
        command: list[str],
        input_text: str,
        cwd: Path,
        manifest: PluginManifest,
        grant: CapabilityGrant | None,
        call_id: str,
        timeout_seconds: int,
        extra_env: dict[str, str] | None = None,
        compatibility_read_grant: bool = True,
        allowed_reads: list[Path] | None = None,
        allowed_unix_sockets: list[Path] | None = None,
    ) -> SandboxRunResult:
        started = time.monotonic()
        run_dir = self.workspace_root / ".cna" / "plugin-runs" / call_id
        run_dir.mkdir(parents=True, exist_ok=True)
        allowed_writes = [run_dir]
        if grant and "workspace.write" in grant.scopes:
            for policy in grant.pathPolicies:
                if policy in {".", "./"}:
                    allowed_writes.append(cwd)
                else:
                    allowed_writes.append((cwd / policy).resolve())
        allowed_reads = self._normalized_paths([*(allowed_reads or self._allowed_read_paths(cwd, manifest, run_dir)), run_dir])

        sandbox_exec = shutil.which("sandbox-exec")
        if sys.platform == "darwin" and sandbox_exec and os.getenv("CNA_DISABLE_PLUGIN_SANDBOX") != "1":
            profile_id = f"sandbox_{call_id}"
            profile_path = self.workspace_root / ".cna" / "sandbox-profiles" / f"{profile_id}.sb"
            profile_path.parent.mkdir(parents=True, exist_ok=True)
            profile_text = self._profile(manifest, allowed_writes, allowed_reads=allowed_reads, compatibility_read_grant=compatibility_read_grant, allowed_unix_sockets=allowed_unix_sockets)
            profile_path.write_text(profile_text, encoding="utf-8")
            compatibility_grants = _compatibility_grants(profile_text)
            read_containment = "compatibility" if compatibility_grants else "strict"
            report = SandboxReport(
                mode="macos-sandbox",
                enforced=True,
                readContainment=read_containment,
                compatibilityGrants=compatibility_grants,
                profileId=profile_id,
                profilePath=str(profile_path),
                profileDigest=sha256_text(profile_text),
                allowedReadPaths=[str(path) for path in allowed_reads],
                allowedWritePaths=[str(path) for path in allowed_writes],
                networkAllowed=self._network_allowed(manifest),
                reason=_sandbox_reason(profile_text, sha256_text(profile_text)),
            )
            wrapped = [sandbox_exec, "-f", str(profile_path), *command]
        else:
            report = SandboxReport(
                mode="policy-only",
                enforced=False,
                readContainment="policy-only",
                compatibilityGrants=[],
                allowedReadPaths=[str(path) for path in allowed_reads],
                allowedWritePaths=[str(path) for path in allowed_writes],
                networkAllowed=self._network_allowed(manifest),
                reason="macOS sandbox-exec unavailable or disabled; policy checks enforced in broker",
            )
            wrapped = command

        process = subprocess.Popen(
            wrapped,
            cwd=str(cwd),
            env=self._environment(run_dir, extra_env),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            stdout, stderr = process.communicate(input=input_text, timeout=timeout_seconds)
            timed_out = False
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except OSError:
                process.kill()
            stdout, stderr = process.communicate()

        return SandboxRunResult(
            returncode=process.returncode,
            stdout=(stdout or "")[-MAX_TAIL:],
            stderr=(stderr or "")[-MAX_TAIL:],
            duration_ms=int((time.monotonic() - started) * 1000),
            timed_out=timed_out,
            report=report,
        )

    def _profile(
        self,
        manifest: PluginManifest,
        allowed_writes: list[Path],
        allowed_reads: list[Path] | None = None,
        compatibility_read_grant: bool = True,
        allowed_unix_sockets: list[Path] | None = None,
    ) -> str:
        lines = [
            "(version 1)",
            "(deny default)",
            "(allow process*)",
            "(allow signal)",
            "(allow sysctl-read)",
            "(allow mach-lookup)",
            "(allow file-read-metadata)",
            "(allow file-map-executable)",
            '(allow file-read-data (literal "/"))',
            '(allow file-read* (literal "/dev/null"))',
            '(allow file-write* (literal "/dev/null"))',
        ]
        if compatibility_read_grant:
            lines.append("(allow file-read-data)")
        for path in self._normalized_paths(allowed_reads or []):
            escaped = _sandbox_path(path)
            lines.append(f'(allow file-read* (subpath "{escaped}"))')
            lines.append(f'(allow file-map-executable (subpath "{escaped}"))')
        for path in allowed_writes:
            escaped = _sandbox_path(path)
            lines.append(f'(allow file-write* (subpath "{escaped}"))')
        if self._network_allowed(manifest):
            lines.append("(allow network*)")
        else:
            lines.append("(deny network*)")
            # Phase 1 Task 2b: the agent's MCP relay must reach its session broker even with network denied.
            # Later rules win in SBPL, so these narrow allows follow the deny.
            for socket_path in allowed_unix_sockets or []:
                rule = unix_socket_allow_rule(Path(socket_path))
                if rule:
                    lines.append(rule)
        return "\n".join(lines) + "\n"

    def _allowed_read_paths(self, cwd: Path, manifest: PluginManifest, run_dir: Path) -> list[Path]:
        paths = [
            cwd,
            run_dir,
            Path(manifest.installedPath or "."),
            self.workspace_root / ".cna",
            Path(sys.executable),
            Path(sys.prefix),
            Path(sys.base_prefix),
            Path("/bin"),
            Path("/usr/bin"),
            Path("/usr/lib"),
            Path("/usr/share"),
            Path("/opt/homebrew"),
            Path("/usr/local"),
            Path("/System/Library"),
            Path("/Library/Developer/CommandLineTools"),
            Path("/Library/Preferences"),
            Path("/private/etc"),
            Path("/private/var/db"),
            Path("/dev"),
        ]
        executable = manifest.runtime.get("executable") if isinstance(manifest.runtime, dict) else None
        if executable:
            resolved = shutil.which(str(executable))
            if resolved:
                paths.append(Path(resolved))
        return self._normalized_paths(paths)

    def _normalized_paths(self, paths: Iterable[Path]) -> list[Path]:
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

    def _environment(self, run_dir: Path, extra_env: dict[str, str] | None = None) -> dict[str, str]:
        env = {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": str(run_dir),
            "TMPDIR": str(run_dir),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONIOENCODING": "utf-8",
        }
        for key, value in (extra_env or {}).items():
            if key and value is not None:
                env[key] = str(value)
        return env

    def _network_allowed(self, manifest: PluginManifest) -> bool:
        return str(manifest.networkPolicy.get("mode", "deny")).lower() in {"allow", "open"} and "network" in {item.lower() for item in manifest.permissions}


def _sandbox_path(path: Path) -> str:
    return str(path).replace("\\", "\\\\").replace('"', '\\"')


def _compatibility_grants(profile_text: str) -> list[str]:
    grants: list[str] = []
    if "(allow file-read-data)" in profile_text:
        grants.append("file-read-data")
    return grants


def _sandbox_reason(profile_text: str, digest: str) -> str:
    grants = _compatibility_grants(profile_text)
    if grants:
        return f"plugin executed under macOS sandbox-exec profile digest={digest}; read containment is compatibility due to {', '.join(grants)}"
    return f"plugin executed under macOS sandbox-exec profile digest={digest}; read containment is strict"


def probe_sandbox_read_containment(workspace_root: str | Path = ".", strict_runner: bool = False) -> dict[str, object]:
    if strict_runner:
        from .strict_runner import probe_strict_runner

        payload = probe_strict_runner(workspace_root)
        return {
            **payload,
            "available": sys.platform == "darwin" and shutil.which("sandbox-exec") is not None,
            "mode": "macos-sandbox" if sys.platform == "darwin" and shutil.which("sandbox-exec") else "policy-only",
            "enforced": sys.platform == "darwin" and shutil.which("sandbox-exec") is not None,
            "readContainment": "strict" if payload.get("strictSandboxUsable") else "policy-only",
            "compatibilityGrants": [],
            "strictProfileUsable": bool(payload.get("strictSandboxUsable")),
        }

    sandbox_exec = shutil.which("sandbox-exec")
    if sys.platform != "darwin" or sandbox_exec is None:
        return {
            "available": False,
            "mode": "policy-only",
            "enforced": False,
            "readContainment": "policy-only",
            "compatibilityGrants": [],
            "strictProfileUsable": False,
            "reason": "sandbox-exec unavailable on this host",
        }

    root = Path(workspace_root).resolve()
    runner = PluginSandboxRunner(root)
    with tempfile.TemporaryDirectory(prefix="cna-sandbox-probe-") as tmp:
        probe_root = Path(tmp)
        run_dir = probe_root / "run"
        plugin_root = probe_root / "plugin"
        workspace = probe_root / "workspace"
        run_dir.mkdir()
        plugin_root.mkdir()
        workspace.mkdir()
        manifest = PluginManifest(
            id="constraint.sandbox_probe",
            name="Sandbox Probe",
            version="1.0.0",
            kind="runtime",
            entrypoint="-c",
            runtime={"executable": sys.executable},
            permissions=["workspace.read"],
            sandbox={"mode": "subprocess", "readonly": True},
            networkPolicy={"mode": "deny"},
            writePolicy={"paths": []},
            costPolicy={},
            installedPath=str(plugin_root),
        )
        allowed_reads = runner._allowed_read_paths(workspace, manifest, run_dir)
        strict_profile = runner._profile(manifest, [run_dir], allowed_reads=allowed_reads, compatibility_read_grant=False)
        profile_path = probe_root / "strict.sb"
        profile_path.write_text(strict_profile, encoding="utf-8")
        result = subprocess.run(
            [sandbox_exec, "-f", str(profile_path), sys.executable, "-c", "print('ok')"],
            cwd=str(workspace),
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        strict_usable = result.returncode == 0 and result.stdout.strip() == "ok"
        compatibility_grants = [] if strict_usable else ["file-read-data"]
        return {
            "available": True,
            "mode": "macos-sandbox",
            "enforced": True,
            "readContainment": "strict" if strict_usable else "compatibility",
            "compatibilityGrants": compatibility_grants,
            "strictProfileUsable": strict_usable,
            "strictProfileReturnCode": result.returncode,
            "strictProfileStderr": (result.stderr or "")[-4000:],
            "reason": "strict sandbox profile can launch Python" if strict_usable else "Python startup requires compatibility read grant on this host",
        }


_UNIX_SOCKET_RULE_FORMS = (
    '(allow network-outbound (remote unix-socket (path-literal "{path}")))',
    '(allow network-outbound (literal "{path}"))',
)
_unix_socket_rule_form: str | None = None
_unix_socket_rule_probed = False


def unix_socket_allow_rule(socket_path: Path) -> str | None:
    """SBPL rule allowing a connection to one Unix socket, in whichever syntax this macOS accepts.

    Not guessed: the first form that ``sandbox-exec`` parses is used (probed once per process), so an
    unsupported form can never make the whole profile invalid. Returns None if no form parses (the relay then
    fails closed). The macOS verification script records which form worked on the user's machine.
    """
    global _unix_socket_rule_form, _unix_socket_rule_probed
    if not _unix_socket_rule_probed:
        _unix_socket_rule_probed = True
        sandbox_exec = shutil.which("sandbox-exec")
        if sys.platform == "darwin" and sandbox_exec:
            for form in _UNIX_SOCKET_RULE_FORMS:
                probe = "(version 1)(allow default)(deny network*)" + form.format(path="/private/tmp/cna-probe.sock")
                try:
                    completed = subprocess.run([sandbox_exec, "-p", probe, "/usr/bin/true"], capture_output=True, timeout=10, check=False)
                except (OSError, subprocess.TimeoutExpired):
                    continue
                if completed.returncode == 0:
                    _unix_socket_rule_form = form
                    break
    if _unix_socket_rule_form is None:
        return None
    return _unix_socket_rule_form.format(path=_sandbox_path(socket_path.resolve()))
