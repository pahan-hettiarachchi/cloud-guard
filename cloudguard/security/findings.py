from dataclasses import asdict, dataclass
from typing import Literal

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]

@dataclass(frozen=True)
class Finding:
    rule_id: str
    source: str
    resource: str
    severity: Severity
    description: str
    remediation: str
    location: str = ""

    def to_dict(self) -> dict:
        return asdict(self)
