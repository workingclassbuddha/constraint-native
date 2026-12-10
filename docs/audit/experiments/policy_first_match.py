"""Phase 0 audit experiment: in the default bundle an earlier allow beats a later deny."""
import os, tempfile
d = tempfile.mkdtemp()
os.environ.update(CNA_SQLITE_PATH=f"{d}/r.sqlite3", CNA_TRUST_BACKEND="file", CNA_TRUST_PATH=f"{d}/trust.key")
from runtime.storage import RunStore
from runtime.policy import evaluate_policy_request
from runtime.schemas import PolicyEvaluationRequest
store = RunStore()
for tags in (["network"], ["read", "network"], ["write"], ["read", "write"]):
    r = PolicyEvaluationRequest(subject="agent:hermes", action="mcp.tool.call", targetPath=".", riskTags=tags)
    dec = evaluate_policy_request(store, r)
    print(f"riskTags={tags!s:22} allowed={dec.allowed!s:5} rule={dec.policyRuleId}")
