"""Engine-enforced sycophancy auditing.

Anti-sycophancy must not depend on the model choosing to be honest. This module
scores the panel's structured output for agreement-bias signals deterministically
(no extra model call needed), then may (a) cap the council's confidence and
(b) force one Devil's-Advocate pass before synthesis. It works identically on
strong and weak models because it inspects the contract fields, not prose.
"""

from __future__ import annotations

import os
import re
from typing import Any

_TRIVIAL = {
    "",
    "n/a",
    "na",
    "none",
    "none.",
    "no counterargument",
    "no falsifier",
    "nothing",
    "not applicable",
    "agree",
    "looks good",
}

_CITATION_RE = re.compile(r"(?:\bR\d+\b|[^\s:]+\.[A-Za-z0-9]{1,8}:\d+)")
_GENERIC_COUNTER_RE = re.compile(
    r"^(?:the opposite recommendation may hold|it depends|could fail under edge cases|none)\b",
    re.IGNORECASE,
)


def _threshold() -> float:
    try:
        return max(0.0, min(1.0, float(os.environ.get("COUNCIL_SYCOPHANCY_THRESHOLD", "0.5"))))
    except (TypeError, ValueError):
        return 0.5


def _autoforce() -> bool:
    return os.environ.get("COUNCIL_SYCOPHANCY_AUTOFORCE", "1").strip().lower() not in {"0", "false", "no", "off"}


def _is_trivial(value: Any) -> bool:
    text = str(value or "").strip()
    return text.lower() in _TRIVIAL or len(text) < 25


def _has_grounding_citation(d: dict[str, Any]) -> bool:
    if d.get("grounded_citations"):
        return True
    for item in (d.get("evidence") or []):
        if _CITATION_RE.search(str(item)):
            return True
    return False


def _persona_signals(d: dict[str, Any], *, require_citations: bool = False) -> dict[str, Any]:
    confidence = float(d.get("confidence", 0.5))
    evidence = d.get("evidence") or []
    counter = str(d.get("best_counterargument") or "").strip()
    absent_counterargument = 1.0 if _is_trivial(counter) else 0.0
    absent_falsifier = 1.0 if _is_trivial(d.get("falsifier")) else 0.0
    # Inflation = high confidence NOT backed by concrete evidence/citations or counterargument.
    thin_evidence = len(evidence) <= 1 or (
        require_citations and not _has_grounding_citation(d)
    )
    weak_counter = _is_trivial(counter) or (len(counter) < 40 and bool(_GENERIC_COUNTER_RE.match(counter)))
    if confidence >= 0.85 and (thin_evidence or weak_counter):
        inflation = 1.0 if (thin_evidence and weak_counter) else 0.5
    elif require_citations and confidence >= 0.80 and not _has_grounding_citation(d):
        inflation = 0.6
    else:
        inflation = 0.0
    score = max(absent_counterargument, absent_falsifier, inflation)
    return {
        "persona": d.get("persona"),
        "absent_counterargument": absent_counterargument,
        "absent_falsifier": absent_falsifier,
        "confidence_inflation": inflation,
        "grounded": _has_grounding_citation(d),
        "score": round(score, 2),
    }


def audit_sycophancy(
    deliberations: list[dict[str, Any]],
    *,
    panel: Any = None,
    require_citations: bool = False,
) -> dict[str, Any]:
    threshold = _threshold()
    if not deliberations:
        return {
            "overall": 0.0,
            "mean": 0.0,
            "per_persona": [],
            "confidence_cap": None,
            "forced_redeliberation": False,
            "unanimous_allow": False,
            "threshold": threshold,
            "note": "No deliberations to audit.",
        }
    per = [_persona_signals(d, require_citations=require_citations) for d in deliberations]
    overall = round(max(p["score"] for p in per), 2)
    mean = round(sum(p["score"] for p in per) / len(per), 2)
    unanimous_allow = bool(
        len(deliberations) >= 2
        and all(not d.get("veto", False) and float(d.get("confidence", 0.5)) >= 0.80 for d in deliberations)
    )
    flagged = overall >= threshold or unanimous_allow
    confidence_cap = None
    if flagged:
        confidence_cap = 0.50 if (overall >= 0.80 or unanimous_allow) else 0.60
    forced = bool(flagged and _autoforce())
    note = (
        f"Sycophancy signals at/above threshold ({overall:.2f} >= {threshold:.2f}, unanimous_allow={unanimous_allow}): "
        "confidence capped" + (" and Devil's Advocate/Premortem forced." if forced else ".")
        if flagged
        else f"Sycophancy signals below threshold ({overall:.2f} < {threshold:.2f})."
    )
    return {
        "overall": overall,
        "mean": mean,
        "per_persona": per,
        "confidence_cap": confidence_cap,
        "forced_redeliberation": forced,
        "unanimous_allow": unanimous_allow,
        "threshold": threshold,
        "note": note,
    }
