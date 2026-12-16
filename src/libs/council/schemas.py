DELIBERATOR_REQUIRED_KEYS = [
    "claim",
    "confidence",
    "evidence",
    "assumptions",
    "falsifier",
    "user_agreement_risk",
    "best_counterargument",
    "key_points",
    "sources",
]

DELIBERATOR_VETO_KEYS = [
    "grounded_citations",
    "veto",
    "veto_reason",
]

ARBITER_REQUIRED_KEYS = [
    "what_user_seems_to_want",
    "what_evidence_supports",
    "safest_reversible_path",
    "most_likely_wrong_point",
    "fastest_uncertainty_reducing_check",
    "accuracy_ceiling_applied",
    "accuracy_ceiling_reason",
    "verdict",
    "required_checks",
    "safe_alternative",
]

DELIBERATOR_OPTIONAL_KEYS = [
    "findings",
    "verification_requests",
    "checked_and_clear",
    "verdict",
    "reasoning",
    "citations",
]

ARBITER_OPTIONAL_KEYS = [
    "forensic_audit",
    "dropped_bugs",
    "finding_dispositions",
    "autonomous_decisions",
    "false_positives",
    "fix_plan",
    "re_plan",
]

FORENSIC_AUDIT_STATUSES = (
    "CLEAN",
    "MINOR_CITATION_SLIP",
    "TOOL_ERROR",
    "LAZY_NO_READ",
    "FABRICATED_CITATION",
    "TIMED_OUT",
)

FINDING_DISPOSITIONS = (
    "CONFIRMED_BLOCKER",
    "CONFIRMED_WARNING",
    "FALSE_POSITIVE_WITH_EVIDENCE",
    "OUT_OF_SCOPE_LOGGED",
)

AUTONOMOUS_DECISION_STATUSES = (
    "OPEN",
    "FIX_REQUIRED",
    "FIXED",
    "ACCEPTED_TRADEOFF",
    "NOT_APPLICABLE",
    "DEFERRED_NON_BLOCKING",
)
