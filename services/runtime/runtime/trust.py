from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from .signing import b64url_encode, verification_key_fingerprint, sha256_text
from .state_paths import default_trust_dir, ensure_private_dir

SERVICE = "app.constraintnative.agentos.governance"
ACCOUNT = "local-signing-key"


@dataclass(frozen=True)
class TrustMaterial:
    backend: str
    service: str
    account: str
    key: bytes | None
    ed25519_private_key: bytes | None = None

    @property
    def initialized(self) -> bool:
        return bool(self.key or self.ed25519_private_key)

    @property
    def fingerprint(self) -> str | None:
        return self.public_key_fingerprint or self.legacy_fingerprint

    @property
    def legacy_fingerprint(self) -> str | None:
        if not self.key:
            return None
        return sha256_text(self.key.decode("utf-8", errors="replace"))[:16]

    @property
    def public_key(self) -> str | None:
        if self.ed25519_private_key:
            try:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
                from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

                key = Ed25519PrivateKey.from_private_bytes(self.ed25519_private_key).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                return b64url_encode(key)
            except Exception:
                return None
        return None

    @property
    def public_key_fingerprint(self) -> str | None:
        if not self.public_key:
            return None
        return verification_key_fingerprint(self.public_key)


class TrustStore:
    def __init__(self, cwd: str | Path = ".", backend: str | None = None) -> None:
        self.cwd = Path(cwd).resolve()
        requested = backend or os.getenv("CNA_TRUST_BACKEND")
        if requested:
            self.backend = requested
        elif os.getenv("CNA_GOVERNANCE_SIGNING_KEY"):
            self.backend = "env"
        elif sys.platform == "darwin":
            self.backend = "keychain"
        else:
            self.backend = "file"
        self.service = os.getenv("CNA_TRUST_SERVICE", SERVICE)
        self.account = os.getenv("CNA_TRUST_ACCOUNT", ACCOUNT)
        if self.backend == "file" and not os.getenv("CNA_TRUST_PATH"):
            self._migrate_legacy_repo_key()

    def _legacy_repo_key_paths(self) -> list[Path]:
        roots = [self.cwd]
        workspace_root = os.getenv("CNA_WORKSPACE_ROOT")
        if workspace_root:
            roots.append(Path(workspace_root).expanduser().resolve())
        candidates: list[Path] = []
        for root in roots:
            for relative in (".cna/trust.key", ".cna/trust/governance.key"):
                candidate = root / relative
                if candidate not in candidates:
                    candidates.append(candidate)
        return candidates

    def _migrate_legacy_repo_key(self) -> None:
        """Move a signing key created inside a repository (pre Phase 1) to the private state dir.

        Keeps the same key so existing proof paths still verify, and removes the in-repo copy that a
        launched agent could read (threat T-K1).
        """
        target = self._file_path()
        if target.exists():
            return
        for legacy in self._legacy_repo_key_paths():
            if not legacy.exists():
                continue
            moves = [
                (legacy, target),
                (legacy.with_suffix(legacy.suffix + ".ed25519"), self._ed25519_file_path()),
                (legacy.with_suffix(legacy.suffix + ".ed25519.pubring.json"), self._pubring_file_path()),
            ]
            for source, destination in moves:
                if not source.exists() or destination.exists():
                    continue
                ensure_private_dir(destination.parent)
                shutil.move(str(source), str(destination))
                try:
                    destination.chmod(0o600)
                except OSError:
                    pass
            return

    def load_or_create(self) -> TrustMaterial:
        key = self.load_key()
        ed25519_key = self.load_ed25519_private_key()
        if key:
            if not ed25519_key:
                ed25519_key = self.rotate_ed25519_private_key()
            return TrustMaterial(self.backend, self.service, self.account, key, ed25519_key)
        key = self.rotate_key()
        ed25519_key = self.load_ed25519_private_key() or self.rotate_ed25519_private_key()
        return TrustMaterial(self.backend, self.service, self.account, key, ed25519_key)

    def status(self) -> TrustMaterial:
        return TrustMaterial(self.backend, self.service, self.account, self.load_key(), self.load_ed25519_private_key())

    def load_key(self) -> bytes | None:
        if os.getenv("CNA_GOVERNANCE_SIGNING_KEY"):
            return os.environ["CNA_GOVERNANCE_SIGNING_KEY"].encode("utf-8")
        if self.backend == "memory":
            key = os.getenv("CNA_MEMORY_TRUST_KEY")
            return key.encode("utf-8") if key else None
        if self.backend == "keychain":
            return self._read_keychain()
        return self._read_file()

    def rotate_key(self) -> bytes:
        key = base64.urlsafe_b64encode(secrets.token_bytes(32))
        if self.backend == "memory":
            os.environ["CNA_MEMORY_TRUST_KEY"] = key.decode("utf-8")
            return key
        if self.backend == "keychain":
            try:
                self._write_keychain(key)
                return key
            except OSError:
                self.backend = "file"
        self._write_file(key)
        return key

    def load_or_create_ed25519_private_key(self) -> bytes:
        key = self.load_ed25519_private_key()
        if key:
            return key
        return self.rotate_ed25519_private_key()

    def load_ed25519_private_key(self) -> bytes | None:
        if os.getenv("CNA_ED25519_SIGNING_KEY"):
            from .signing import b64url_decode

            return b64url_decode(os.environ["CNA_ED25519_SIGNING_KEY"])
        if self.backend == "memory":
            value = os.getenv("CNA_MEMORY_ED25519_KEY")
            if value:
                from .signing import b64url_decode

                return b64url_decode(value)
            return None
        if self.backend == "keychain":
            return self._read_keychain(account=f"{self.account}.ed25519", raw_b64url=True)
        return self._read_file(self._ed25519_file_path(), raw_b64url=True)

    def trusted_public_keys(self) -> list[str]:
        """Public keys this machine vouches for: the current key plus every key retired by rotation.

        Local proof verification trusts exactly this set. Keys embedded in a proof bundle are never trusted
        on their own (claims C-P1, threat T-K3).
        """
        keys = list(self._load_retired_public_keys())
        current = self.status().public_key
        if current and current not in keys:
            keys.append(current)
        return keys

    def _retire_current_public_key(self) -> None:
        current = self.status().public_key
        if not current:
            return
        retired = self._load_retired_public_keys()
        if current in retired:
            return
        self._save_retired_public_keys([*retired, current])

    def _load_retired_public_keys(self) -> list[str]:
        if os.getenv("CNA_ED25519_SIGNING_KEY"):
            return []
        raw: str | None
        if self.backend == "memory":
            raw = os.getenv("CNA_MEMORY_ED25519_PUBRING")
        elif self.backend == "keychain":
            value = self._read_keychain(account=f"{self.account}.ed25519.pubring")
            raw = value.decode("utf-8") if value else None
        else:
            path = self._pubring_file_path()
            raw = path.read_text(encoding="utf-8") if path.exists() else None
        if not raw:
            return []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return []
        return [key for key in data.get("retiredPublicKeys", []) if isinstance(key, str)]

    def _save_retired_public_keys(self, keys: list[str]) -> None:
        payload = json.dumps({"retiredPublicKeys": keys}, sort_keys=True)
        if self.backend == "memory":
            os.environ["CNA_MEMORY_ED25519_PUBRING"] = payload
            return
        if self.backend == "keychain":
            try:
                self._write_keychain(payload.encode("utf-8"), account=f"{self.account}.ed25519.pubring")
                return
            except OSError:
                pass
        self._write_file(payload.encode("utf-8"), path=self._pubring_file_path())

    def _pubring_file_path(self) -> Path:
        ed_path = self._ed25519_file_path()
        return ed_path.with_suffix(ed_path.suffix + ".pubring.json")

    def rotate_ed25519_private_key(self) -> bytes:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption

        self._retire_current_public_key()
        key = Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        encoded = b64url_encode(key).encode("utf-8")
        if self.backend == "memory":
            os.environ["CNA_MEMORY_ED25519_KEY"] = encoded.decode("utf-8")
            return key
        if self.backend == "keychain":
            try:
                self._write_keychain(encoded, account=f"{self.account}.ed25519")
                return key
            except OSError:
                self.backend = "file"
        self._write_file(encoded, path=self._ed25519_file_path())
        return key

    def _file_path(self) -> Path:
        configured = os.getenv("CNA_TRUST_PATH")
        if configured:
            return Path(configured).expanduser().resolve()
        return default_trust_dir() / "governance.key"

    def _ed25519_file_path(self) -> Path:
        configured = os.getenv("CNA_ED25519_TRUST_PATH")
        if configured:
            return Path(configured).expanduser().resolve()
        return self._file_path().with_suffix(self._file_path().suffix + ".ed25519")

    def _read_file(self, path: Path | None = None, raw_b64url: bool = False) -> bytes | None:
        path = path or self._file_path()
        if not path.exists():
            return None
        value = path.read_bytes().strip() or None
        if value and raw_b64url:
            from .signing import b64url_decode

            return b64url_decode(value.decode("utf-8"))
        return value

    def _write_file(self, key: bytes, path: Path | None = None) -> None:
        path = path or self._file_path()
        ensure_private_dir(path.parent, restrict_existing=path.parent == default_trust_dir())
        # Create with 0600 from the start so the key is never briefly world-readable under a loose umask.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, key)
        finally:
            os.close(fd)
        try:
            path.chmod(0o600)
        except OSError:
            pass

    def _read_keychain(self, account: str | None = None, raw_b64url: bool = False) -> bytes | None:
        completed = subprocess.run(
            ["security", "find-generic-password", "-s", self.service, "-a", account or self.account, "-w"],
            text=True,
            capture_output=True,
            timeout=5,
            check=False,
        )
        if completed.returncode != 0:
            return None
        value = completed.stdout.strip()
        if value and raw_b64url:
            from .signing import b64url_decode

            return b64url_decode(value)
        return value.encode("utf-8") if value else None

    def _write_keychain(self, key: bytes, account: str | None = None) -> None:
        account = account or self.account
        subprocess.run(
            ["security", "delete-generic-password", "-s", self.service, "-a", account],
            text=True,
            capture_output=True,
            timeout=5,
            check=False,
        )
        completed = subprocess.run(
            [
                "security",
                "add-generic-password",
                "-U",
                "-s",
                self.service,
                "-a",
                account,
                "-w",
                key.decode("utf-8"),
            ],
            text=True,
            capture_output=True,
            timeout=5,
            check=False,
        )
        if completed.returncode != 0:
            raise OSError(completed.stderr.strip() or "could not write governance key to macOS Keychain")
