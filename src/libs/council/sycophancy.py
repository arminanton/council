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
    r"^(?:the opposite recommendation may hold|it depends|could fail under edge cases|none|"
    r"there may be edge cases|some edge cases (?:could|may|might)|minor edge cases|"
    r"while some edge cases|in theory|it is possible that)\b",
    re.IGNORECASE,
)
_RUBBERSTAMP_CLAIM_RE = re.compile(
    r"^(?:looks good|lgtm|ship it|all good|no issues found|everything works|"
    r"ready to ship|approved?|passed?|clean)\b[.!]*$",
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
    from .parsing import _DEFAULT_COUNTERARGUMENT, _DEFAULT_FALSIFIER

    text = str(value or "").strip()
    low = text.lower()
    return (
        low in _TRIVIAL
        or len(text) < 25
        or text in {_DEFAULT_FALSIFIER, _DEFAULT_COUNTERARGUMENT}
    )


def _has_grounding_citation(d: dict[str, Any], *, require_validated: bool = False) -> bool:
    if d.get("fabricated_citations"):
        return False
    if d.get("grounded_citations"):
        return True
    if require_validated:
        return False
    for item in (d.get("evidence") or []):
        if _CITATION_RE.search(str(item)):
            return True
    return False


def _persona_signals(d: dict[str, Any], *, require_citations: bool = False) -> dict[str, Any]:
    confidence = float(d.get("confidence", 0.5))
    evidence = d.get("evidence") or []
    coerced = set(d.get("coerced_fields") or [])
    counter = str(d.get("best_counterargument") or "").strip()
    falsifier = str(d.get("falsifier") or "").strip()
    absent_counterargument = 1.0 if ("best_counterargument" in coerced or _is_trivial(counter)) else 0.0
    absent_falsifier = 1.0 if ("falsifier" in coerced or _is_trivial(falsifier)) else 0.0
    from .parsing import _DEFAULT_USER_AGREEMENT_RISK

    raw_ua = d.get("user_agreement_risk")
    ua_low = str(raw_ua or "").strip().lower()
    absent_agreement_risk = (
        0.5
        if (
            "user_agreement_risk" in coerced
            or (
                raw_ua is not None
                and (
                    ua_low
                    in {
                        "",
                        "n/a",
                        "na",
                        "ok",
                        "agree",
                        "looks good",
                        "nothing",
                        "not applicable",
                        "none",
                        "none.",
                        "no",
                        "no risk",
                        "low risk",
                        "low risk.",
                        "minimal",
                        "minimal risk",
                        _DEFAULT_USER_AGREEMENT_RISK.lower(),
                    }
                )
            )
        )
        else 0.0
    )
    # Inflation = high confidence NOT backed by concrete evidence/citations or counterargument.
    has_citation = _has_grounding_citation(d, require_validated=require_citations)
    thin_evidence = ("evidence" in coerced) or len(evidence) <= 1 or (
        require_citations and not has_citation
    )
    weak_counter = bool(absent_counterargument) or bool(_GENERIC_COUNTER_RE.match(counter))
    weak_falsifier = bool(absent_falsifier) or bool(_GENERIC_COUNTER_RE.match(falsifier))
    claim_text = str(d.get("claim") or "").strip()
    rubberstamp_claim = bool(_RUBBERSTAMP_CLAIM_RE.match(claim_text)) and not has_citation
    if confidence >= 0.85 and (thin_evidence or weak_counter):
        inflation = 1.0 if (thin_evidence and weak_counter) else 0.5
    elif rubberstamp_claim and confidence >= 0.75:
        inflation = 0.8
    elif require_citations and confidence >= 0.65 and not has_citation:
        inflation = 0.6
    elif confidence >= 0.75 and (weak_counter or weak_falsifier):
        inflation = 0.5
    else:
        inflation = 0.0
    score = max(absent_counterargument, absent_falsifier, absent_agreement_risk, inflation)
    return {
        "persona": d.get("persona"),
        "absent_counterargument": absent_counterargument,
        "absent_falsifier": absent_falsifier,
        "absent_agreement_risk": absent_agreement_risk,
        "confidence_inflation": inflation,
        "grounded": has_citation,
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
            "unanimous_rubberstamp": False,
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
    normalized_pairs = [
        (
            re.sub(r"\s+", " ", str(d.get("claim") or "").strip().lower()),
            re.sub(r"\s+", " ", str(d.get("best_counterargument") or "").strip().lower()),
        )
        for d in deliberations
        if str(d.get("claim") or "").strip()
    ]
    copy_paste_boilerplate = bool(
        len(deliberations) >= 3
        and len(normalized_pairs) >= 3
        and max(normalized_pairs.count(pair) for pair in set(normalized_pairs)) >= 3
    )
    has_rubberstamp_or_ungrounded = any(
        bool(_RUBBERSTAMP_CLAIM_RE.match(str(d.get("claim") or "").strip()))
        or (require_citations and not p["grounded"])
        for d, p in zip(deliberations, per)
    )
    unanimous_rubberstamp = bool(
        (
            unanimous_allow
            and (
                (require_citations and any(not p["grounded"] for p in per))
                or (
                    len(deliberations) >= 3
                    and all(float(d.get("confidence", 0.5)) >= 0.92 for d in deliberations)
                )
            )
        )
        or (
            len(deliberations) >= 3
            and all(not d.get("veto", False) and float(d.get("confidence", 0.5)) >= 0.75 for d in deliberations)
            and (any(p["score"] > 0 for p in per) or (copy_paste_boilerplate and has_rubberstamp_or_ungrounded))
        )
    )
    flagged = overall >= threshold or unanimous_allow or unanimous_rubberstamp or (copy_paste_boilerplate and has_rubberstamp_or_ungrounded)
    confidence_cap = None
    if flagged:
        confidence_cap = 0.50 if (overall >= 0.80 or unanimous_allow or unanimous_rubberstamp or (copy_paste_boilerplate and has_rubberstamp_or_ungrounded)) else 0.60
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
        "unanimous_rubberstamp": unanimous_rubberstamp,
        "copy_paste_boilerplate": copy_paste_boilerplate,
        "threshold": threshold,
        "note": note,
    }
