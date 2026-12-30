import json
from pathlib import Path
from cloudguard.aws.policy_analyzer import detect_admin_wildcard

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"

def test_insecure_policy_detected():
    policy = json.loads((FIXTURES / "insecure_policy.json").read_text())
    findings = detect_admin_wildcard(policy, "test")
    assert len(findings) == 1
    assert findings[0].rule_id == "IAM-001"

def test_restricted_policy_not_flagged():
    policy = json.loads((FIXTURES / "secure_policy.json").read_text())
    assert detect_admin_wildcard(policy, "test") == []

def test_deny_wildcard_not_flagged():
    assert detect_admin_wildcard({"Statement": {"Effect": "Deny", "Action": "*", "Resource": "*"}}, "test") == []
