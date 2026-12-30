WEIGHTS = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1}

def calculate_risk_score(findings) -> int:
    """Illustrative risk heuristic, not a security certification."""
    return max(0, 100 - sum(WEIGHTS.get(f["severity"] if isinstance(f, dict) else f.severity, 0) for f in findings))
