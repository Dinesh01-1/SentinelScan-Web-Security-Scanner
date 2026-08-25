from dataclasses import dataclass, asdict
from typing import Optional
import json

@dataclass
class Finding:
    name: str
    category: str
    severity: str
    score: float
    description: str
    evidence: str
    recommendation: str
    url: str
    cwe: Optional[str] = None

    def to_dict(self):
        return asdict(self)

def findings_to_json(findings):
    return json.dumps([f.to_dict() for f in findings], indent=2)
