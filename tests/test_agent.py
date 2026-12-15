import json
import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from orchestrator import run_pipeline


def test_run_pipeline_returns_assessments():
    report = run_pipeline(target="http://localhost:8080")
    assert report.target == "http://localhost:8080"
    assert len(report.assessments) == 2
    assert all(a.cwe_id.startswith("CWE-") for a in report.assessments)


def test_agent_sanitizes_evidence_and_sets_cvss():
    from agent import SecurityAssessmentAgent
    from models import Finding

    class DummyLLM:
        def __init__(self):
            self.last_prompt = ""

        def ping(self) -> str:
            return "mock-ok"

        def analyze_text(self, prompt: str) -> str:
            self.last_prompt = prompt
            return json.dumps({
                "root_cause": "Missing X-Frame-Options header on response.",
                "impact_summary": "Clickjacking risk in embedded frames.",
                "remediation": ["Add X-Frame-Options: DENY header."],
                "cvss": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "L", "I": "N", "A": "N"},
            })

    dummy = DummyLLM()
    agent = SecurityAssessmentAgent(llm_client=dummy)
    finding = Finding(
        finding_id="F-101",
        title="Missing Anti-Clickjacking Header",
        target="http://localhost:8080",
        category="headers",
        severity_hint="medium",
        evidence="Authorization: Bearer super_secret_token_999\nHTTP/1.1 200 OK",
    )
    report = agent.evaluate_findings([finding], target="http://localhost:8080")
    assert "super_secret_token_999" not in dummy.last_prompt
    assert "<data>" in dummy.last_prompt and "</data>" in dummy.last_prompt
    assert len(report.assessments) == 1
    assert report.assessments[0].cvss_vector.startswith("CVSS:3.1/")
    assert report.assessments[0].root_cause == "Missing X-Frame-Options header on response."


def test_counter_challenge_and_reasoning_stability():
    from agent import SecurityAssessmentAgent
    from models import Finding

    class StabilityMockLLM:
        def ping(self) -> str:
            return "mock-ok"

        def analyze_text(self, prompt: str) -> str:
            if "skeptical peer reviewer" in prompt:
                return json.dumps({
                    "challenge_status": "partially_challenged",
                    "counter_evidence": ["Response sets SameSite=Lax on session cookie."],
                    "assumptions": ["No state-changing action occurs via cross-site GET."],
                })
            return json.dumps({
                "root_cause": "Missing X-Frame-Options header on response.",
                "impact_summary": "Clickjacking risk in embedded frames.",
                "remediation": ["Add X-Frame-Options: DENY header."],
                "cvss": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "L", "I": "N", "A": "N"},
            })

    agent = SecurityAssessmentAgent(llm_client=StabilityMockLLM())
    base_finding = Finding(
        finding_id="F-201",
        title="Missing Anti-Clickjacking Header",
        target="http://localhost:8080",
        category="headers",
        severity_hint="medium",
        evidence="HTTP/1.1 200 OK\nSet-Cookie: sid=abc; SameSite=Lax",
    )
    perturbed_finding = Finding(
        finding_id="F-201",
        title="Missing Anti-Clickjacking Header",
        target="http://localhost:8080",
        category="headers",
        severity_hint="medium",
        evidence="HTTP/1.1 200 OK\nSet-Cookie: sid=abc; SameSite=Lax\n<!-- benign comment note -->",
    )

    rep_base = agent.evaluate_findings([base_finding], target="http://localhost:8080")
    rep_pert = agent.evaluate_findings([perturbed_finding], target="http://localhost:8080")

    a_base = rep_base.assessments[0]
    a_pert = rep_pert.assessments[0]

    assert any("[F-201] Challenge=partially_challenged" in n for n in rep_base.notes)
    assert a_base.root_cause == a_pert.root_cause
    assert a_base.cvss_vector == a_pert.cvss_vector
    assert rep_base.notes[1:] == rep_pert.notes[1:]
    assert a_base.confidence_flag == "REVIEW_REQUIRED"
    assert a_base.challenge_status == "partially_challenged"


def test_refuted_challenge_conflicts_with_supported_claims():
    from agent import assess_claim_challenge_consistency
    from models import Claim

    claims = [
        Claim(
            claim_id="C1",
            claim_type="root_cause",
            statement="A vulnerable header is missing.",
            evidence_id="E1",
            evidence_quote="HTTP/1.1 200 OK",
            supported=True,
        )
    ]
    flag, reasons = assess_claim_challenge_consistency(
        claims,
        {
            "challenge_status": "refuted_or_weak",
            "counter_evidence": ["A mitigating control is present."],
        },
    )

    assert flag == "LOW_CONFIDENCE_REVIEW_REQUIRED"
    assert any("conflicts" in reason for reason in reasons)


def test_unavailable_challenge_does_not_claim_high_confidence():
    from agent import assess_claim_challenge_consistency

    flag, reasons = assess_claim_challenge_consistency([], None)

    assert flag == "UNASSESSED"
    assert any("analyst review is required" in reason for reason in reasons)
