from cloudguard.security.findings import Finding

def detect_admin_wildcard(policy: dict, resource: str) -> list[Finding]:
    """Flag explicit Allow Action:* Resource:* statements; not effective-permission analysis."""
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    findings = []
    for statement in statements:
        if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
            continue
        actions = statement.get("Action", [])
        resources = statement.get("Resource", [])
        actions = [actions] if isinstance(actions, str) else actions
        resources = [resources] if isinstance(resources, str) else resources
        if "*" in actions and "*" in resources:
            findings.append(Finding(
                rule_id="IAM-001", source="AWS IAM", resource=resource,
                severity="CRITICAL", description="Policy allows Action:* on Resource:*",
                remediation="Replace unrestricted access with task-specific actions and resources."
            ))
    return findings
