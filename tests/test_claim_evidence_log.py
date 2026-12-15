from pathlib import Path

from agent import SecurityAssessmentAgent, build_evidence_chunks, verify_and_attach_claims
from audit import AuditLog
from cvss import CVSSVector
from models import EvidenceChunk, Finding
from review_cli import Decision, record_review_decision


class _DummyLLM:
    def __init__(self, reply: str):
        self._reply = reply

    def ping(self) -> str:
        return "mock-ok"

    def analyze_text(self, prompt: str) -> str:
        return self._reply


def test_build_evidence_chunks_assigns_ids():
    chunks = build_evidence_chunks("HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: *")
    assert len(chunks) == 2
    assert chunks[0].chunk_id == "E1"
    assert chunks[1].chunk_id == "E2"
    assert "Access-Control-Allow-Origin: *" in chunks[1].text


def test_verify_claims_marks_valid_and_rejects_hallucinated_ref():
    chunks = [
        EvidenceChunk(chunk_id="E1", text="Access-Control-Allow-Origin: *", start=0, end=31),
    ]
    claims = verify_and_attach_claims(
        raw_claims=[
            {
                "claim_type": "root_cause",
                "statement": "Wildcard CORS header allows any origin.",
                "evidence_id": "E1",
            },
            {
                "claim_type": "impact",
                "statement": "Fabricated evidence reference claim.",
                "evidence_id": "E99",
            },
        ],
        chunks=chunks,
        fallback_root_cause="",
        fallback_impact="",
        fallback_remediation=[],
    )
    assert len(claims) == 2
    assert claims[0].supported is True
    assert claims[0].evidence_id == "E1"
    assert claims[0].evidence_quote == "Access-Control-Allow-Origin: *"

    assert claims[1].supported is False
    assert claims[1].evidence_id == "E99"
    assert claims[1].evidence_quote == ""


def test_agent_and_audit_record_claim_counts(tmp_path: Path):
    llm_reply = """
    {
      "root_cause": "Missing CSP header.",
      "impact_summary": "Low-to-medium defense-in-depth gap.",
      "remediation": ["Add Content-Security-Policy header"],
      "claims": [
        {"claim_type": "root_cause", "statement": "CSP header missing in response.", "evidence_id": "E1"},
        {"claim_type": "impact", "statement": "Unverified external reference.", "evidence_id": "E404"}
      ],
      "cvss": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "L", "I": "N", "A": "N"}
    }
    """
    finding = Finding(
        finding_id="F001",
        title="Missing CSP",
        target="http://127.0.0.1:3000",
        severity_hint="medium",
        evidence="HTTP/1.1 200 OK\nX-Frame-Options: DENY",
    )
    agent = SecurityAssessmentAgent(llm_client=_DummyLLM(llm_reply))
    report = agent.evaluate_findings([finding], target="http://127.0.0.1:3000")
    assessment = report.assessments[0]

    assert len(assessment.evidence_chunks) == 2
    assert assessment.claims[0].supported is True
    assert assessment.claims[1].supported is False

    audit_path = tmp_path / "audit.jsonl"
    audit = AuditLog(path=str(audit_path))
    decision = Decision(finding_id="F001", decision="approve", note="checked")
    record_review_decision(audit, decision, assessment=assessment)

    assert audit.verify() is True
    content = audit_path.read_text(encoding="utf-8")
    assert '"supported_claims": 1' in content
    assert '"unsupported_claims": 1' in content
    assert '"confidence_flag": "REVIEW_REQUIRED"' in content
    assert '"challenge_status": "challenge_unavailable"' in content


def test_cvss_consistency_guard_flags_unsupported_high_score_without_rewriting_cvss():
    vector = CVSSVector(AV="N", AC="L", PR="N", UI="N", S="C", C="H", I="H", A="H")
    expected_score, expected_severity = vector.score()
    llm_reply = """
    {
      "root_cause": "Unverified critical claim.",
      "impact_summary": "High impact claim without grounded evidence.",
      "remediation": ["Validate configuration"],
      "claims": [
        {"claim_type": "root_cause", "statement": "Claim with non-existent evidence.", "evidence_id": "E99"}
      ],
      "cvss": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"}
    }
    """
    finding = Finding(
        finding_id="F009",
        title="Over-scored Finding",
        target="http://127.0.0.1:3000",
        severity_hint="critical",
        evidence="HTTP/1.1 200 OK\nServer: Werkzeug",
    )
    report = SecurityAssessmentAgent(llm_client=_DummyLLM(llm_reply)).evaluate_findings(
        [finding], target="http://127.0.0.1:3000"
    )
    assessment = report.assessments[0]

    assert assessment.risk_score == expected_score
    assert assessment.severity == expected_severity
    assert assessment.cvss_vector == vector.to_string()
    assert assessment.confidence_flag == "CVSS_EVIDENCE_REVIEW_REQUIRED"
    assert any("CVSS consistency guard" in note and "F009" in note for note in report.notes)
