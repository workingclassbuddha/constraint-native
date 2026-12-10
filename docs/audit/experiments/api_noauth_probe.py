"""Phase 0 audit experiment: unauthenticated + rebinding-style requests to the local API."""
import os, sys, tempfile, json
d = tempfile.mkdtemp()
os.environ.update(CNA_SQLITE_PATH=f"{d}/r.sqlite3", CNA_TRUST_BACKEND="file", CNA_TRUST_PATH=f"{d}/trust.key")
os.environ.pop("CNA_LOCAL_API_TOKEN", None)
from fastapi.testclient import TestClient
from runtime.api import app
c = TestClient(app, base_url="http://attacker.example:8765")  # Host header an attacker page could send via DNS rebinding
for method, url, body in [
    ("get", "/health", None),
    ("get", "/trust/status", None),
    ("post", "/policy/presets/{}/install", None),
    ("post", "/trust/rotate", {}),
    ("post", "/trust/rotate", {"confirm": True}),
]:
    if "{}" in url:
        url = url.format("read-only-repo")
    r = getattr(c, method)(url, **({"json": body} if body is not None else {}))
    print(method.upper(), url, "Host=attacker.example ->", r.status_code, r.text[:90].replace("\n"," "))
os.environ["CNA_LOCAL_API_TOKEN"] = "t0ken"
r = c.post("/trust/rotate", json={"confirm": True})
print("with CNA_LOCAL_API_TOKEN set, no header ->", r.status_code)
