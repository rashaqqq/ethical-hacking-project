from dataclasses import dataclass
from typing import List, Optional

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

console = Console()


@dataclass
class Decision:
    finding_id: str
    decision: str  # "approve" | "reject" | "modify"
    note: str = ""
    final_severity: Optional[str] = None
    approve_active_verification: bool = False


def _format_claims_summary(assessment) -> str:
    claims = getattr(assessment, "claims", None) or []
    if not claims:
        return "No structured claims recorded."

    lines: List[str] = []
    for c in claims:
        status = "SUPPORTED" if getattr(c, "supported", False) else "UNSUPPORTED"
        eid = getattr(c, "evidence_id", None) or "NONE"
        ctype = getattr(c, "claim_type", "root_cause")
        stmt = getattr(c, "statement", "")
        quote = getattr(c, "evidence_quote", "") or "No matching evidence chunk."
        lines.append(f"[{getattr(c, 'claim_id', 'C')} | {ctype} | {status} | ref={eid}] {stmt}")
        lines.append(f"  Evidence: {quote}")
    return "\n".join(lines)


def _show(i, n, assessment):
    t = Table.grid(padding=(0, 2))
    t.add_row("CWE:", f"CWE-{assessment.cwe_id} ({assessment.cwe_name})")
    t.add_row("Severity:", assessment.severity)
    t.add_row("Risk score:", f"{assessment.risk_score}/10")
    t.add_row("Evidence confidence flag:", getattr(assessment, "confidence_flag", "UNASSESSED"))
    reasons = getattr(assessment, "confidence_reasons", None) or []
    if reasons:
        t.add_row("Review reasons:", "; ".join(reasons))
    t.add_row("Summary:", assessment.summary)
    t.add_row("Remediation:", "; ".join(assessment.remediation) or "-")
    t.add_row("Claim-Evidence Log:", _format_claims_summary(assessment))
    if assessment.safe_verification:
        t.add_row("Suggested safe check:", assessment.safe_verification)
    console.print(Panel(t, title=f"Finding {i}/{n} - {assessment.finding_id}"))


def record_review_decision(audit, decision: Decision, assessment=None) -> None:
    if audit is None:
        return
    claims = getattr(assessment, "claims", None) or []
    supported_count = sum(1 for c in claims if getattr(c, "supported", False))
    unsupported_count = sum(1 for c in claims if not getattr(c, "supported", False))
    audit.log(
        "human_review_decision",
        finding_id=decision.finding_id,
        decision=decision.decision,
        final_severity=decision.final_severity or "",
        note=decision.note,
        approve_active_verification=decision.approve_active_verification,
        supported_claims=supported_count,
        unsupported_claims=unsupported_count,
        challenge_status=getattr(assessment, "challenge_status", "not_run"),
        confidence_flag=getattr(assessment, "confidence_flag", "UNASSESSED"),
    )


def review(assessments, audit=None):
    decisions = []
    for i, a in enumerate(assessments, 1):
        _show(i, len(assessments), a)
        c = Prompt.ask("[a]pprove / [r]eject / [m]odify", choices=["a", "r", "m"], default="a")
        d = Decision(finding_id=a.finding_id, decision={"a": "approve", "r": "reject", "m": "modify"}[c])
        if c == "m":
            d.final_severity = Prompt.ask(
                "New severity", choices=["low", "medium", "high", "critical"], default=a.severity
            )
            d.note = Prompt.ask("Note", default="")
        elif c == "r":
            d.note = Prompt.ask("Reason", default="")
        if a.safe_verification and c != "r":
            console.print(f"[cyan]Agent suggests safe verification:[/cyan] {a.safe_verification}")
            d.approve_active_verification = Confirm.ask("Approve this safe active check?", default=False)
        record_review_decision(audit, d, assessment=a)
        decisions.append(d)
    return decisions


def auto_review(assessments, audit=None):
    """مراجعة تلقائية آمنة لأغراض الاختبار والاعتماد السريع."""
    decisions = []
    for a in assessments:
        d = Decision(finding_id=a.finding_id, decision="approve", note="auto")
        record_review_decision(audit, d, assessment=a)
        decisions.append(d)
    return decisions


def ask_phrase(target, reason):
    console.print(
        Panel(
            f"[bold red]ACTIVE VERIFICATION[/bold red] on [bold]{target}[/bold]\nReason: {reason}\n"
            "This may send attack-like requests. Local lab targets only.",
            title="Approval gate",
        )
    )
    return input("Type the approval phrase exactly (Enter to cancel): ")
