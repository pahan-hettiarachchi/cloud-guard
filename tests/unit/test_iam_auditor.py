from cloudguard.aws.iam_auditor import IAMAuditor

class FakePaginator:
    def paginate(self):
        return iter([{"Users": [{"UserName": "alice"}]}, {"Users": [{"UserName": "bob"}]}])

class FakeIAM:
    def get_paginator(self, name):
        assert name == "list_users"
        return FakePaginator()
    def list_mfa_devices(self, UserName):
        return {"MFADevices": [{"SerialNumber": "device"}] if UserName == "bob" else []}

def test_iam_mfa_and_pagination():
    findings = IAMAuditor(FakeIAM()).audit_users_mfa()
    assert len(findings) == 1
    assert findings[0].resource == "alice"
