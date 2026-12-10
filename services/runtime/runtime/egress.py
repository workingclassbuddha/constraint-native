"""Network egress broker (Phase 2.3).

A per-session HTTP CONNECT proxy on 127.0.0.1 that tunnels only to allowlisted hostnames and records every
attempt (and each tunnel's byte counts) as a signed path event. Clients reach it via HTTPS_PROXY/HTTP_PROXY with
a per-session credential.

On its own this is advisory: a process can ignore proxy settings. It becomes a boundary once the Phase 2.2
macOS sandbox denies direct outbound connections except to this proxy. Until then sessions must not describe
their network as "proxy allowlist" enforced.
"""

from __future__ import annotations

import base64
import secrets
import socket
import threading
from secrets import compare_digest

from .schemas import PathEvent, PathEventType
from .secrets import carries_canary, redact_text
from .storage import RunStore

MAX_HEADER_BYTES = 16 * 1024


def host_allowed(host: str, allowlist: list[str]) -> bool:
    """Exact hostname match, or ``*.suffix`` for strict subdomains. IP literals only match if listed exactly."""
    value = host.strip().lower().rstrip(".")
    for entry in allowlist:
        pattern = entry.strip().lower().rstrip(".")
        if not pattern:
            continue
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".example.com"
            if value.endswith(suffix) and len(value) > len(suffix):
                return True
        elif value == pattern:
            return True
    return False


class EgressProxy:
    def __init__(self, store: RunStore, path_key: str, allowed_hosts: list[str], subject: str = "agent:egress", canaries: dict[str, str] | None = None) -> None:
        self.store = store
        self.path_key = path_key
        self.allowed_hosts = list(allowed_hosts)
        self.subject = subject
        self.canaries = dict(canaries or {})
        self.token = secrets.token_urlsafe(24)
        self._server: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stopped = threading.Event()
        self._record_lock = threading.Lock()
        self.address: tuple[str, int] = ("127.0.0.1", 0)

    @property
    def port(self) -> int:
        return self.address[1]

    def start(self) -> "EgressProxy":
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(16)
        server.settimeout(0.2)
        self._server = server
        self.address = server.getsockname()
        self._thread = threading.Thread(target=self._serve, name=f"cna-egress-{self.path_key}", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stopped.set()
        if self._server is not None:
            try:
                self._server.close()
            except OSError:
                pass
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None

    def client_env(self) -> dict[str, str]:
        url = f"http://cna:{self.token}@127.0.0.1:{self.port}"
        return {"HTTPS_PROXY": url, "https_proxy": url, "HTTP_PROXY": url, "http_proxy": url, "ALL_PROXY": url, "NO_PROXY": "", "no_proxy": ""}

    # -- serving ---------------------------------------------------------------------------------

    def _serve(self) -> None:
        while not self._stopped.is_set():
            server = self._server
            if server is None:
                return
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, client: socket.socket) -> None:
        client.settimeout(30)
        try:
            header = self._read_header(client)
        except OSError:
            client.close()
            return
        if header is None:
            client.close()
            return
        request_line, headers = header
        parts = request_line.split()
        method = parts[0].upper() if parts else ""
        target = parts[1] if len(parts) > 1 else ""
        if not self._authorized(headers):
            self._record("network:connect", target_host(target), target_port(target), False, "proxy credentials missing or invalid")
            self._reply(client, 407, "Proxy Authentication Required", extra='Proxy-Authenticate: Basic realm="constraint-native"\r\n')
            client.close()
            return
        if method != "CONNECT":
            self._record("network:connect", target_host(target), target_port(target), False, "only CONNECT tunnels are supported")
            self._reply(client, 403, "Forbidden")
            client.close()
            return
        host, port = target_host(target), target_port(target)
        if host and carries_canary(host, self.canaries):
            # Checked before the allowlist: a wildcard entry (*.example.com) would otherwise let the canary out in
            # the hostname, via DNS and SNI, even though the tunnel's contents are encrypted.
            self._record("network:connect", host, port, False, "destination carries canary material")
            self._reply(client, 403, "Forbidden")
            client.close()
            return
        if not host or port is None or not host_allowed(host, self.allowed_hosts):
            self._record("network:connect", host, port, False, "host not in allowlist")
            self._reply(client, 403, "Forbidden")
            client.close()
            return
        try:
            upstream = socket.create_connection((host, port), timeout=10)
        except OSError as exc:
            self._record("network:connect", host, port, True, f"upstream connect failed: {type(exc).__name__}")
            self._reply(client, 502, "Bad Gateway")
            client.close()
            return
        self._record("network:connect", host, port, True, "host in allowlist")
        self._reply(client, 200, "Connection Established")
        up, down = self._pipe(client, upstream)
        self._record("network:close", host, port, True, "tunnel closed", bytes_up=up, bytes_down=down)

    def _read_header(self, client: socket.socket) -> tuple[str, dict[str, str]] | None:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = client.recv(4096)
            if not chunk:
                return None
            data += chunk
            if len(data) > MAX_HEADER_BYTES:
                return None
        head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1")
        lines = head.split("\r\n")
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                headers[name.strip().lower()] = value.strip()
        return lines[0], headers

    def _authorized(self, headers: dict[str, str]) -> bool:
        value = headers.get("proxy-authorization", "")
        if not value.lower().startswith("basic "):
            return False
        try:
            decoded = base64.b64decode(value.split(None, 1)[1]).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return False
        _user, _, password = decoded.partition(":")
        return bool(password) and compare_digest(password, self.token)

    @staticmethod
    def _reply(client: socket.socket, code: int, text: str, extra: str = "") -> None:
        try:
            client.sendall(f"HTTP/1.1 {code} {text}\r\n{extra}Content-Length: 0\r\n\r\n".encode("latin-1"))
        except OSError:
            pass

    @staticmethod
    def _pipe(client: socket.socket, upstream: socket.socket) -> tuple[int, int]:
        counts = {"up": 0, "down": 0}

        def forward(source: socket.socket, sink: socket.socket, key: str) -> None:
            try:
                while True:
                    chunk = source.recv(65536)
                    if not chunk:
                        break
                    sink.sendall(chunk)
                    counts[key] += len(chunk)
            except OSError:
                pass
            finally:
                try:
                    sink.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        threads = [
            threading.Thread(target=forward, args=(client, upstream, "up"), daemon=True),
            threading.Thread(target=forward, args=(upstream, client, "down"), daemon=True),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        client.close()
        upstream.close()
        return counts["up"], counts["down"]

    def _record(self, action: str, host: str, port: int | None, allowed: bool, reason: str, bytes_up: int | None = None, bytes_down: int | None = None) -> None:
        data: dict[str, object] = {"host": redact_text(host, self.canaries)[0] if host else host, "port": port, "allowed": allowed, "reason": reason, "source": "egress_proxy"}
        if bytes_up is not None:
            data |= {"bytesUp": bytes_up, "bytesDown": bytes_down}
        with self._record_lock:
            self.store.append_path_event(
                PathEvent(
                    runId=self.path_key,
                    sequence=self.store.next_path_sequence(self.path_key),
                    type=PathEventType.POLICY_DECISION,
                    subject=self.subject,
                    action=action,
                    data=data,
                )
            )


def target_host(target: str) -> str:
    value = target.strip()
    if "://" in value:
        value = value.split("://", 1)[1].split("/", 1)[0]
    if value.startswith("["):
        return value[1 : value.find("]")] if "]" in value else ""
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


def target_port(target: str) -> int | None:
    value = target.strip()
    if "://" in value:
        scheme, rest = value.split("://", 1)
        hostport = rest.split("/", 1)[0]
        if ":" in hostport.rsplit("]", 1)[-1]:
            value = hostport
        else:
            return 443 if scheme == "https" else 80
    port = value.rsplit(":", 1)[-1] if ":" in value.rsplit("]", 1)[-1] else ""
    return int(port) if port.isdigit() else None
