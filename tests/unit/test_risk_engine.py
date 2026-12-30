from cloudguard.security.risk_engine import calculate_risk_score

def test_empty():
    assert calculate_risk_score([]) == 100

def test_critical():
    assert calculate_risk_score([{"severity": "CRITICAL"}]) == 90

def test_floor():
    assert calculate_risk_score([{"severity": "CRITICAL"}] * 20) == 0
