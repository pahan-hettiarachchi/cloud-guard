from cloudguard.security.findings import Finding

class IAMAuditor:
    """Read-only IAM checks. Requires IAM list permissions; no AWS calls on import."""
    def __init__(self, client=None):
        if client is None:
            import boto3
            client = boto3.client("iam")
        self.iam = client

    def list_users(self) -> list[dict]:
        paginator = self.iam.get_paginator("list_users")
        return [user for page in paginator.paginate() for user in page["Users"]]

    def audit_users_mfa(self) -> list[Finding]:
        """Inventory users without MFA; may include users without console access."""
        findings = []
        for user in self.list_users():
            name = user["UserName"]
            devices = self.iam.list_mfa_devices(UserName=name)["MFADevices"]
            if not devices:
                findings.append(Finding(
                    rule_id="IAM-002", source="AWS IAM", resource=name,
                    severity="HIGH", description="IAM user has no registered MFA device (console access not evaluated)",
                    remediation="Verify whether console access exists; require MFA where applicable."
                ))
        return findings
