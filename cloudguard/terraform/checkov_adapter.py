import json
import subprocess
from pathlib import Path
from cloudguard.security.findings import Finding

class ScannerError(RuntimeError):
    pass

def scan_terraform(directory: str | Path) -> list[Finding]:
    directory = Path(directory).resolve()
    if not directory.is_dir():
        raise ValueError(f"Terraform directory does not exist: {directory}")
    try:
        result = subprocess.run(
            ["checkov", "-d", str(directory), "--framework", "terraform", "-o", "json", "--compact"],
            capture_output=True, text=True, timeout=180, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ScannerError(f"Could not run Checkov: {exc}") from exc
    if result.returncode not in (0, 1):
        raise ScannerError(f"Checkov failed (exit {result.returncode}): {result.stderr[-500:]}")
    try:
        data = json.loads(result.stdout)
        if isinstance(data, list):
            data = next((item for item in data if item.get("check_type") == "terraform"), {})
        failed = data["results"]["failed_checks"]
    except (ValueError, KeyError, TypeError, StopIteration) as exc:
        raise ScannerError("Checkov did not produce expected JSON findings") from exc
    findings = []
    for item in failed:
        severity = str(item.get("severity") or "MEDIUM").upper()
        if severity not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            severity = "MEDIUM"
        findings.append(Finding(
            rule_id=item.get("check_id", "UNKNOWN"), source="Terraform",
            resource=item.get("resource", "unknown"), severity=severity,
            description=item.get("check_name", "Terraform security check failed"),
            remediation=f"Review Checkov rule {item.get('check_id', 'UNKNOWN')} and harden the configuration.",
            location=str(item.get("file_path", "")),
        ))
    return findings
