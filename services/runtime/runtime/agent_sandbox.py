"""macOS sandbox around interactive agent processes.

Profile shape: ``(allow default)`` plus targeted denies. Reads of $HOME, the installation and the source project are denied,
then only the session directories and the required software are re-allowed. Interactive sessions use private
temporary storage and deny access to shared temp files. Offline mode allows only the session's local MCP socket.
An egress allowlist additionally permits the session proxy port.

Every Seatbelt detail that could not be verified off macOS is **probed** with ``sandbox-exec`` at runtime rather
than assumed; if a needed rule can't be expressed, the launch is refused (fail closed).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from .sandbox import _sandbox_path
from .sandbox import unix_socket_allow_rule as _unix_socket_allow_rule

PROFILE_VERSION = "agent-sandbox/3"

# Re-denied after the allows, in case an allowed prefix is broader than intended.
HOME_SECRET_DIRS = (".ssh", ".aws", ".gnupg", ".config/gcloud", ".kube", ".docker", "Library/Keychains")
SHARED_TEMP_DIRS = (Path("/private/tmp"), Path("/private/var/tmp"), Path("/private/var/folders"))


class SandboxUnavailable(RuntimeError):
    pass


@dataclass
class AgentSandboxSpec:
    capsule: Path
    managed_home: Path | None
    home: Path
    state_dir: Path
    repo_root: Path
    read_prefixes: list[Path] = field(default_factory=list)
    broker_socket: Path | None = None
    egress_port: int | None = None
    source_workspace: Path | None = None
    private_tmp: Path | None = None
    offline: bool = False
    restricted_reads: bool = False


# -- environment probes (monkeypatchable in tests) -----------------------------------------------


def macos_sandbox_expected() -> bool:
    return sys.platform == "darwin"


def sandbox_exec_path() -> str | None:
    found = shutil.which("sandbox-exec")
    if found:
        return found
    return "/usr/bin/sandbox-exec" if Path("/usr/bin/sandbox-exec").exists() else None


def unix_socket_allow_rule(path: Path) -> str | None:
    return _unix_socket_allow_rule(path)


_LOOPBACK_RULE_FORMS = (
    '(allow network-outbound (remote ip "localhost:{port}"))',
    '(allow network-outbound (remote tcp "localhost:{port}"))',
)
_loopback_form: str | None = None
_loopback_probed = False


def loopback_port_allow_rule(port: int) -> str | None:
    """SBPL rule allowing TCP to 127.0.0.1:<port>, in whichever syntax this macOS accepts (probed once)."""
    global _loopback_form, _loopback_probed
    if not _loopback_probed:
        _loopback_probed = True
        _loopback_form = _first_parsing_form(_LOOPBACK_RULE_FORMS, port=8)
    return _loopback_form.format(port=port) if _loopback_form else None


_nested_supported: bool | None = None


def nested_sandbox_supported() -> bool:
    """Can a sandboxed process apply its own sandbox-exec profile? (Codex does this for its shell.)"""
    global _nested_supported
    if _nested_supported is None:
        exe = sandbox_exec_path()
        if not (macos_sandbox_expected() and exe):
            _nested_supported = False
        else:
            try:
                completed = subprocess.run(
                    [exe, "-p", "(version 1)(allow default)", exe, "-p", "(version 1)(allow default)", "/usr/bin/true"],
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
                _nested_supported = completed.returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                _nested_supported = False
    return _nested_supported


def _first_parsing_form(forms: tuple[str, ...], **values) -> str | None:
    exe = sandbox_exec_path()
    if not (macos_sandbox_expected() and exe):
        return None
    for form in forms:
        probe = "(version 1)(allow default)(deny network*)" + form.format(**values)
        try:
            completed = subprocess.run([exe, "-p", probe, "/usr/bin/true"], capture_output=True, timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if completed.returncode == 0:
            return form
    return None


def check_profile(sandbox_exec: str, profile_path: Path) -> tuple[bool, str]:
    """Parse-and-run check before launching anything under the profile."""
    try:
        completed = subprocess.run([sandbox_exec, "-f", str(profile_path), "/usr/bin/true"], capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    return completed.returncode == 0, (completed.stderr or completed.stdout or "").strip()


# -- profile -----------------------------------------------------------------------------------


def _resolved(path: Path) -> Path:
    return Path(os.path.realpath(path))


def build_agent_profile(spec: AgentSandboxSpec) -> str:
    home = _resolved(spec.home)
    state_dir = _resolved(spec.state_dir)
    repo = _resolved(spec.repo_root)
    # With a linked CLI the installation and the project being copied can be on different volumes.
    roots = tuple(dict.fromkeys((repo, _resolved(spec.source_workspace or repo))))
    session_dirs = [spec.capsule, *([spec.managed_home] if spec.managed_home else [])]
    if spec.private_tmp is not None:
        private_tmp = _resolved(spec.private_tmp)
        if (
            private_tmp.parent != _resolved(spec.capsule).parent
            or private_tmp in {_resolved(p) for p in session_dirs}
            or private_tmp in SHARED_TEMP_DIRS
        ):
            raise SandboxUnavailable("private temp must be a separate directory in this session")
        session_dirs.append(private_tmp)

    def quote(path: Path) -> str:
        return _sandbox_path(_resolved(path))

    lines = [
        "(version 1)",
        f"; {PROFILE_VERSION}",
        "(allow default)",
        "",
        "; reads: protect the home, installation, source and state, with narrow session and runtime exceptions",
    ]
    if spec.restricted_reads:
        # Only the broker holds project data. Limit process reads to OS dependencies,
        # explicitly trusted runtimes and disposable session files.
        # dyld needs the root directory itself and its system caches to bootstrap
        # Python. A literal directory grant does not grant its descendants.
        lines += ["(deny file-read*)", '(allow file-read-data (literal "/"))', "(allow file-map-executable)"]
        for system in ("/System", "/usr/lib", "/usr/share", "/usr/bin", "/bin", "/dev",
                       "/private/etc", "/private/var/db/timezone", "/private/var/db/dyld",
                       "/private/var/db/oah", "/Library/Apple", "/Library/Preferences", "/opt/homebrew/Cellar"):
            lines.append(f'(allow file-read* (subpath "{system}"))')
        lines += ["(deny appleevent-send)", '(deny process-exec (literal "/usr/bin/osascript"))']
    # Apply broad rules first. An interpreter prefix containing the project must not reopen it,
    # but a runtime inside the project still needs its own narrower grant. A tie goes to deny.
    reads = {_resolved(path): "allow" for path in [*session_dirs, *spec.read_prefixes]}
    reads.update(dict.fromkeys((home, state_dir, *roots), "deny"))
    if spec.private_tmp is not None:
        reads.update(dict.fromkeys(SHARED_TEMP_DIRS, "deny"))
    for path in sorted(reads, key=lambda p: len(p.parts)):
        lines.append(f'({reads[path]} file-read* (subpath "{_sandbox_path(path)}"))')
    if spec.private_tmp is not None and spec.broker_socket is not None:
        # Long state paths force the Unix broker into /tmp. Never grant access to its parent.
        lines.append(f'(allow file-read* (literal "{quote(spec.broker_socket)}"))')
    lines.append("(allow file-read-metadata)")
    lines.append("; secrets re-denied after every allow")
    for secret in [state_dir / "trust", state_dir / "api-token", *(root / ".cna" for root in roots), *(home / name for name in HOME_SECRET_DIRS)]:
        lines.append(f'(deny file-read* (subpath "{quote(secret)}"))')

    lines += [
        "",
        "; Keychain items made by the security CLI are readable without a prompt by anything running /usr/bin/security",
        "; (verified on macOS 27). The agent never needs it.",
        '(deny process-exec (literal "/usr/bin/security"))',
    ]
    lines += ["", "; writes: the session, temp dirs and devices only", "(deny file-write*)"]
    lines.append('(allow file-write* (subpath "/dev"))')
    if spec.private_tmp is None:
        for shared_dir in ("/private/tmp", "/private/var/folders"):
            lines.append(f'(allow file-write* (subpath "{shared_dir}"))')
    for root in roots:
        # Projects may themselves live under a temp directory.
        lines.append(f'(deny file-write* (subpath "{_sandbox_path(root)}"))')
    for path in session_dirs:
        lines.append(f'(allow file-write* (subpath "{quote(path)}"))')

    if spec.restricted_reads and spec.source_workspace:
        # A trusted executable or interpreter directory must never reopen the project.
        lines.append(f'(deny file-read* (subpath "{quote(spec.source_workspace)}"))')
        lines.append(f'(deny file-write* (subpath "{quote(spec.source_workspace)}"))')
    if spec.offline and spec.egress_port is not None:
        raise SandboxUnavailable("offline mode cannot allow an egress proxy")
    if spec.offline or spec.egress_port is not None:
        lines += ["", "; network: deny direct connections", "(deny network*)"]
        if spec.broker_socket is not None:
            rule = unix_socket_allow_rule(Path(spec.broker_socket))
            if not rule:
                raise SandboxUnavailable("no supported sandbox rule for the MCP broker socket; refusing to deny network without it")
            lines.append(rule)
    if spec.egress_port is not None:
        rule = loopback_port_allow_rule(spec.egress_port)
        if not rule:
            raise SandboxUnavailable("no supported sandbox rule for the egress proxy port; refusing to launch with network denied")
        lines.append(rule)
    return "\n".join(lines) + "\n"


# -- install prefixes --------------------------------------------------------------------------


def agent_install_prefixes(executable: str, home: Path) -> list[Path]:
    """Read grants for software installed under the home or in temporary storage."""
    home_real = _resolved(home)
    prefixes: list[Path] = []

    def add(path: Path | None) -> None:
        if path is None:
            return
        real = _resolved(path)
        if real.is_relative_to(home_real) and real != home_real and real not in prefixes:
            prefixes.append(real)

    def add_executable(path: Path) -> None:
        if path not in prefixes and path not in SHARED_TEMP_DIRS and any(path.is_relative_to(root) for root in SHARED_TEMP_DIRS):
            prefixes.append(path)

    found = shutil.which(executable) or executable
    real = _resolved(Path(found))
    if real.exists():
        # A standalone executable in a shared temp folder needs only the file itself.
        if real.is_relative_to(home_real):
            add(_package_root(real, home_real) or real.parent)
        else:
            add_executable(real)
        interpreter = _shebang_interpreter(real)
        if interpreter is not None:
            if interpreter.is_relative_to(home_real):
                add(interpreter.parent.parent if interpreter.parent.name == "bin" else interpreter.parent)
            else:
                add_executable(interpreter)
    for extra in os.getenv("CNA_SANDBOX_EXTRA_READ", "").split(os.pathsep):
        if extra.strip():
            add(Path(extra.strip()).expanduser())
    return prefixes


def _package_root(path: Path, stop: Path) -> Path | None:
    current = path.parent
    for _ in range(8):
        if (current / "package.json").exists():
            return current
        if current == stop or current.parent == current:
            return None
        current = current.parent
    return None


def _shebang_interpreter(path: Path) -> Path | None:
    try:
        with path.open("rb") as handle:
            first = handle.readline(256)
    except OSError:
        return None
    if not first.startswith(b"#!"):
        return None
    parts = first[2:].decode("utf-8", errors="replace").strip().split()
    if not parts:
        return None
    if Path(parts[0]).name == "env" and len(parts) > 1:
        located = shutil.which(parts[1])
        return _resolved(Path(located)) if located else None
    return _resolved(Path(parts[0]))
