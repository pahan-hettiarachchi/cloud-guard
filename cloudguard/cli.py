import argparse
import json
from pathlib import Path
from cloudguard.aws.iam_auditor import IAMAuditor
from cloudguard.aws.policy_analyzer import detect_admin_wildcard
from cloudguard.reports.report_generator import write_reports
from cloudguard.security.risk_engine import calculate_risk_score
from cloudguard.terraform.checkov_adapter import scan_terraform

def main():
    parser = argparse.ArgumentParser(description="CloudGuard read-only security auditor")
    parser.add_argument("--terraform", type=Path, help="Terraform directory to scan using Checkov")
    parser.add_argument("--policy", type=Path, help="Local IAM policy JSON to check")
    parser.add_argument("--aws-iam", action="store_true", help="Audit live IAM users (AWS credentials required)")
    parser.add_argument("--output", type=Path, default=Path("reports"))
    args = parser.parse_args()
    if not any((args.terraform, args.policy, args.aws_iam)):
        parser.error("Specify --terraform, --policy, or --aws-iam")
    findings = []
    if args.policy:
        findings += detect_admin_wildcard(json.loads(args.policy.read_text(encoding="utf-8")), str(args.policy))
    if args.terraform:
        findings += scan_terraform(args.terraform)
    if args.aws_iam:
        findings += IAMAuditor().audit_users_mfa()
    paths = write_reports(findings, args.output)
    print(f"Findings: {len(findings)} | Illustrative score: {calculate_risk_score(findings)}/100")
    print(f"Reports: {paths[0]}, {paths[1]}")

if __name__ == "__main__":
    main()
