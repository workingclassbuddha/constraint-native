"""Selected text files only. The agent never receives a filesystem path to this snapshot."""

from __future__ import annotations

import hashlib
import os
import stat
import unicodedata
from contextlib import contextmanager
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..agents.launch import _exact_hostname
from ..governance import scan_prompt_injection
from ..path_safety import DEFAULT_IGNORED_DIRS
from ..secrets import redact_text
from ..state_paths import default_state_dir

MAX_FILE = 256 * 1024
MAX_TOTAL = 16 * 1024 * 1024
MAX_FILES = 2000
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def key(path: str) -> str:
    return unicodedata.normalize("NFC", path).casefold()


def valid_path(value: str) -> bool:
    if not value or len(value) > 1024 or not value.isprintable() or "\\" in value:
        return False
    for part in key(value).split("/"):
        if (
            not part
            or part.startswith(".")
            or part in DEFAULT_IGNORED_DIRS
            or part
            in {
                "node_modules",
                "credentials",
                "credentials.json",
                "id_rsa",
                "id_ed25519",
                "secrets",
                "secrets.json",
            }
            or part.endswith((".pem", ".key", ".p12", ".pfx", ".kdbx", ".keystore"))
        ):
            return False
    return not redact_text(value)[1] and scan_prompt_injection(value) != "tainted"


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str
    access: Literal["read", "draft", "block"]


class Provider(BaseModel):
    label: str
    executable: str
    host: str
    key: str
    name: str


PROVIDERS = {
    "claude-code": Provider(
        label="Claude Code", executable="claude", host="api.anthropic.com", key="ANTHROPIC_API_KEY", name="Anthropic"
    ),
    "codex-cli": Provider(
        label="Codex CLI", executable="codex", host="api.openai.com", key="OPENAI_API_KEY", name="OpenAI"
    ),
}


class Profile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    root: str
    preset: Literal["read", "review", "custom"] = "review"
    rules: list[Rule] = Field(min_length=1, max_length=200)
    agent: Literal["claude-code", "codex-cli"] = "claude-code"
    hosts: list[str] = Field(default_factory=lambda: ["api.anthropic.com"], max_length=20)
    retention: int = Field(default=90, ge=1, le=3650)

    @model_validator(mode="before")
    @classmethod
    def default_destination(cls, data):
        if isinstance(data, dict) and data.get("agent") == "codex-cli" and "hosts" not in data:
            return {**data, "hosts": [PROVIDERS["codex-cli"].host]}
        return data

    def check(self):
        root = Path(self.root)
        if (
            not root.is_absolute()
            or not root.is_dir()
            or root != root.resolve()
            or not self.root.isprintable()
            or redact_text(self.root)[1]
        ):
            raise ValueError("Select an existing local folder without aliases.")
        if (
            Path.home().resolve().is_relative_to(root)
            or default_state_dir().resolve().is_relative_to(root)
            or root.is_relative_to(default_state_dir().resolve())
        ):
            raise ValueError("Choose a project outside the firewall's private storage, not your home folder.")
        if self.preset != "custom" and self.hosts != [PROVIDERS[self.agent].host]:
            raise ValueError("Additional destinations require Custom permissions.")
        if not self.hosts or any(_exact_hostname(host) != host for host in self.hosts):
            raise ValueError("Enter exact, lowercase provider hostnames.")
        seen = set()
        for rule in self.rules:
            if rule.path != "." and not valid_path(rule.path):
                raise ValueError("Remove hidden, sensitive or invalid paths from the selection.")
            if key(rule.path) in seen:
                raise ValueError("Choose one permission per path.")
            seen.add(key(rule.path))
        if all(r.access == "block" for r in self.rules):
            raise ValueError("Choose at least one file or folder.")
        return root

    def access(self, path: str) -> str:
        if not valid_path(path):
            return "block"
        matches = [r for r in self.rules if r.path == "." or path == r.path or path.startswith(r.path + "/")]
        if not matches or any(
            r.access == "block"
            and (r.path == "." or key(path) == key(r.path) or key(path).startswith(key(r.path) + "/"))
            for r in self.rules
        ):
            return "block"
        if self.preset == "read":
            return "read"
        return max(matches, key=lambda r: len(r.path)).access


@contextmanager
def parent(root: Path, path: str):
    """Open every component relative to a pinned directory, including the project root."""
    if not valid_path(path):
        raise ValueError("Path outside selection.")
    fd = os.open("/", DIRECTORY)
    try:
        for part in (*root.parts[1:], *path.split("/")[:-1]):
            child = os.open(part, DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd, path.split("/")[-1]
    finally:
        os.close(fd)


def read_file(fd: int, name: str) -> tuple[str, int]:
    entry = os.stat(name, dir_fd=fd, follow_symlinks=False)
    if not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1 or entry.st_size > MAX_FILE:
        raise ValueError("Only small, unlinked text files can be reviewed.")
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not os.path.samestat(entry, info) or info.st_nlink != 1:
            raise ValueError("File changed while opening.")
        raw = stream.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE or b"\0" in raw:
        raise ValueError("Unsupported file.")
    return raw.decode("utf-8"), stat.S_IMODE(info.st_mode) & 0o777


class Snapshot:
    def __init__(self, profile: Profile):
        self.profile = profile
        root = profile.check()
        self.identity = [root.stat().st_dev, root.stat().st_ino]
        self.files: dict[str, str] = {}
        self.drafts: dict[str, str] = {}
        self.directories: set[str] = set()
        self.skipped = 0
        self.size = 0
        self.names: set[str] = set()
        for rule in profile.rules:
            if rule.access == "block":
                continue
            if rule.path != "." and profile.access(rule.path) == "block":
                raise ValueError("An excluded folder contains a selected file.")
            if rule.path == ".":
                with parent(root, "root") as (fd, _):
                    self._walk(fd, "")
            else:
                with parent(root, rule.path) as (fd, name):
                    self._visit(fd, name, rule.path, required=True)

    def _walk(self, fd, prefix):
        if prefix in self.directories:
            return
        self.directories.add(prefix)
        for name in sorted(os.listdir(fd)):
            self._visit(fd, name, prefix + name)

    def _visit(self, fd, name, path, required=False):
        if path in self.files or path + "/" in self.directories:
            return
        if self.profile.access(path) == "block":
            self.skipped += 1
            return
        if key(path) in self.names:
            raise ValueError("Ambiguous file names. Choose a smaller selection.")
        self.names.add(key(path))
        if len(self.names) > MAX_FILES:
            raise ValueError("Select a smaller project (up to 2,000 entries).")
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            child = os.open(name, DIRECTORY, dir_fd=fd)
            try:
                self._walk(child, path + "/")
            finally:
                os.close(child)
            return
        try:
            content, _ = read_file(fd, name)
            if redact_text(content)[1] or scan_prompt_injection(content) == "tainted":
                raise ValueError("Sensitive or suspicious text.")
        except (ValueError, PermissionError) as exc:
            if required:
                raise ValueError("Selected file is sensitive, linked, inaccessible or unsupported.") from exc
            self.skipped += 1
            return
        self.size += len(content.encode())
        if self.size > MAX_TOTAL:
            raise ValueError("Select less than 16 MiB of text.")
        self.files[path] = content

    def propose(self, path: str, text: str):
        if self.profile.access(path) != "draft":
            raise ValueError("Draft permission required.")
        directory = path.rpartition("/")[0] + "/" if "/" in path else ""
        if path not in self.files and path not in self.drafts:
            if directory not in self.directories or key(path) in self.names:
                raise ValueError("Choose an available file or a new name in a selected folder.")
        if (
            len(text.encode()) > MAX_FILE
            or "\0" in text
            or redact_text(text)[1]
            or scan_prompt_injection(text) == "tainted"
        ):
            raise ValueError("Sensitive, suspicious or unsupported draft.")
        total = sum(len(v.encode()) for k, v in self.drafts.items() if k != path) + len(text.encode())
        if total > MAX_TOTAL:
            raise ValueError("Draft limit reached.")
        self.names.add(key(path))
        self.drafts[path] = text

    def changes(self):
        return [
            {"path": path, "before": self.files.get(path), "after": text}
            for path, text in sorted(self.drafts.items())
            if self.files.get(path) != text
        ]
