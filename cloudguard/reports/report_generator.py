import csv
import json
from pathlib import Path
from cloudguard.security.findings import Finding

def write_reports(findings: list[Finding], output_dir: str | Path = "reports") -> tuple[Path, Path]:
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    rows = [f.to_dict() for f in findings]
    json_path, csv_path = directory / "findings.json", directory / "findings.csv"
    json_path.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    fields = ["rule_id", "source", "resource", "severity", "description", "remediation", "location"]
    with csv_path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    return json_path, csv_path
