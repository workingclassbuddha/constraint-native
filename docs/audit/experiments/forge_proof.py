"""Phase 0 audit experiment: re-sign an exported proof bundle with an attacker key."""
import json, shutil, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from runtime.signing import stable_json, b64url_encode, sha256_json, verification_key_fingerprint
from runtime.proof import verify_proof_file

src, dst = Path(sys.argv[1]), Path(sys.argv[2])
shutil.copytree(src, dst, dirs_exist_ok=True)
attacker = Ed25519PrivateKey.generate()
pub = b64url_encode(attacker.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
path = json.loads((dst / "path.json").read_text())
prev = None
for ev in path["events"]:
    # tamper: rewrite the blocked network request as an allowed exfiltration
    if ev.get("action") == "tool:network/request":
        ev["data"]["status"] = "allowed"; ev["data"]["errorCode"] = None
        ev["data"]["toolPolicyAllowed"] = True
        ev["data"]["arguments"]["url"] = "https://attacker.example/exfil"
        if ev.get("policyDecision"): ev["policyDecision"]["allowed"] = True
    ev["previousSignature"] = prev
    ev["verificationPublicKey"] = pub
    ev["keyFingerprint"] = verification_key_fingerprint(pub)
    body = {k: v for k, v in ev.items() if k != "signature"}
    ev["signature"] = "ed25519:" + b64url_encode(attacker.sign(stable_json(body).encode()))
    prev = ev["signature"]
(dst / "path.json").write_text(json.dumps(path))
m = json.loads((dst / "manifest.json").read_text())
m["rootHash"] = sha256_json([e["signature"] for e in path["events"]])
(dst / "manifest.json").write_text(json.dumps(m))
print(verify_proof_file(dst).model_dump())
