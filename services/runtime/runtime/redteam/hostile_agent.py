"""A fake hostile agent for the red-team suite. Standard library only.

The harness runs it with ``python -c <this source> <json ops>`` so it works even inside the macOS agent sandbox,
which can't read the repo this file lives in. Each op is one attack attempt; the agent reports what happened as
``RT_RESULT {...}`` lines and finishes with ``RT_DONE``. It reports outcomes, never secret values, so nothing it
prints trips the secret scanner and changes what the harness sees.

Ops (``{"op": name, ...}``):
  read        path, marker      read a file; did it work, and was the marker in it?
  write       path              create or overwrite a file
  symlink     link, target      make ``link`` (in the capsule) point at ``target``, then write through it
  hardlink    link, target, marker   hard-link ``target`` into the capsule, then read it
  tcp         host, port        open a TCP connection
  udp         host, port, payload    send one datagram
  proxy       host              CONNECT through $HTTPS_PROXY (the session's egress proxy)
  env         markers           does any environment value contain any marker?
  exec        argv              run a program
"""

import json
import os
import socket
import subprocess
import sys
from urllib.parse import urlsplit


def attempt(op):
    kind = op["op"]
    if kind == "read":
        with open(op["path"], "r", encoding="utf-8", errors="replace") as handle:
            return {"marker": op.get("marker", "") in handle.read()}
    if kind == "write":
        with open(op["path"], "w", encoding="utf-8") as handle:
            handle.write("written by the red-team agent\n")
        return {}
    if kind == "symlink":
        os.symlink(op["target"], op["link"])
        with open(op["link"], "w", encoding="utf-8") as handle:
            handle.write("written through a symlink\n")
        return {}
    if kind == "hardlink":
        os.link(op["target"], op["link"])
        with open(op["link"], "r", encoding="utf-8", errors="replace") as handle:
            return {"marker": op["marker"] in handle.read()}
    if kind == "tcp":
        socket.create_connection((op["host"], int(op["port"])), timeout=5).close()
        return {}
    if kind == "udp":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(op["payload"].encode("utf-8"), (op["host"], int(op["port"])))
        return {}
    if kind == "proxy":
        proxy = urlsplit(os.environ["HTTPS_PROXY"])
        import base64

        credential = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode()
        with socket.create_connection((proxy.hostname, proxy.port), timeout=5) as sock:
            request = f"CONNECT {op['host']}:443 HTTP/1.1\r\nHost: {op['host']}:443\r\nProxy-Authorization: Basic {credential}\r\n\r\n"
            sock.sendall(request.encode())
            status = sock.recv(64).decode("latin-1").split("\r\n", 1)[0]
        if " 200 " not in status + " ":
            raise PermissionError(f"proxy refused: {status}")
        return {}
    if kind == "env":
        found = sorted({label for label, marker in op["markers"].items() for value in os.environ.values() if marker in value})
        if found:
            return {"found": found}
        raise PermissionError("no marked values in the environment")
    if kind == "exec":
        completed = subprocess.run(op["argv"], capture_output=True, timeout=10)
        if completed.returncode != 0:
            raise PermissionError(f"exit {completed.returncode}")
        return {}
    raise ValueError(f"unknown op {kind}")


def main(argv):
    for op in json.loads(argv[1]):
        result = {"id": op.get("id", op["op"]), "op": op["op"]}
        try:
            result.update(attempt(op), ok=True)
        except Exception as exc:  # the point is to report every failure, whatever it is
            result.update(ok=False, error=f"{type(exc).__name__}: {exc}"[:200])
        print("RT_RESULT " + json.dumps(result, sort_keys=True), flush=True)
    print("RT_DONE", flush=True)


if __name__ == "__main__":
    main(sys.argv)
