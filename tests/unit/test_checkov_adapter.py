import json
from subprocess import CompletedProcess
import pytest
from cloudguard.terraform import checkov_adapter

def test_parses_failed_checks(monkeypatch, tmp_path):
    payload = {"results": {"failed_checks": [{"check_id": "CKV_AWS_24", "resource": "aws_security_group.ssh", "check_name": "SSH open", "file_path": "/main.tf"}]}}
    monkeypatch.setattr(checkov_adapter.subprocess, "run", lambda *a, **kw: CompletedProcess(a, 1, json.dumps(payload), ""))
    result = checkov_adapter.scan_terraform(tmp_path)
    assert result[0].source == "Terraform"
    assert result[0].rule_id == "CKV_AWS_24"

def test_invalid_output_fails_closed(monkeypatch, tmp_path):
    monkeypatch.setattr(checkov_adapter.subprocess, "run", lambda *a, **kw: CompletedProcess(a, 2, "", "failed"))
    with pytest.raises(checkov_adapter.ScannerError):
        checkov_adapter.scan_terraform(tmp_path)
