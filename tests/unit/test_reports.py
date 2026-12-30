import json
from cloudguard.reports.report_generator import write_reports
from cloudguard.security.findings import Finding

def test_write_reports(tmp_path):
    finding = Finding("X-1", "test", "asset", "LOW", "description", "fix")
    json_file, csv_file = write_reports([finding], tmp_path)
    assert json.loads(json_file.read_text())[0]["rule_id"] == "X-1"
    assert "X-1" in csv_file.read_text()
