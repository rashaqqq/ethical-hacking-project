from dataclasses import dataclass, field
from typing import List, Literal, Optional

ClaimType = Literal["root_cause", "impact", "remediation"]


@dataclass
class EvidenceChunk:
    chunk_id: str
    text: str
    start: int = 0
    end: int = 0


@dataclass
class Claim:
    claim_id: str
    claim_type: ClaimType
    statement: str
    evidence_id: Optional[str] = None
    evidence_quote: str = ""
    supported: bool = False


@dataclass
class Finding:
    finding_id: str
    title: str
    target: str
    category: str = "general"
    severity_hint: str = "medium"
    evidence: str = ""
    cwe_id: Optional[str] = None


@dataclass
class RiskAssessment:
    finding_id: str
    cwe_id: str
    cwe_name: str
    risk_score: float
    severity: str
    summary: str
    remediation: List[str] = field(default_factory=list)
    safe_verification: str = ""
    cvss_vector: str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"
    root_cause: str = ""
    claims: List[Claim] = field(default_factory=list)
    evidence_chunks: List[EvidenceChunk] = field(default_factory=list)
    challenge_status: str = "not_run"
    counter_evidence: List[str] = field(default_factory=list)
    confidence_flag: str = "UNASSESSED"
    confidence_reasons: List[str] = field(default_factory=list)


@dataclass
class AgentReport:
    target: str
    assessments: List[RiskAssessment] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
