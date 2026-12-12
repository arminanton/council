"""Robust extraction + coercion of persona JSON into the Council contracts.

Real models do not always return clean JSON: they wrap it in ``` fences, add a
sentence of preamble, use single quotes, or trail commas. This module extracts
the first balanced JSON object with best-effort repairs, then coerces it into
the required deliberator/arbiter shapes WITHOUT fabricating content. When a
field is missing it is filled from an honest fallback (and ``parse_ok`` records
whether the model's structured output was usable) so downstream consumers can
tell real reasoning from a degraded pass instead of silently emitting canned
boilerplate.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .schemas import ARBITER_REQUIRED_KEYS, DELIBERATOR_REQUIRED_KEYS


def _strip_fences(text: str) -> str:
    s = text.strip()
    if s.startswith("```"):
        s = re.sub(r"^```[a-zA-Z0-9_-]*\n?", "", s)
        s = re.sub(r"\n?```\s*$", "", s).strip()
    return s


def _repairs(chunk: str):
    yield chunk
    # drop trailing commas before } or ]
    yield re.sub(r",(\s*[}\]])", r"\1", chunk)
    # naive single -> double quote, then drop trailing commas
    yield re.sub(r",(\s*[}\]])", r"\1", chunk.replace("'", '"'))
    # strip a stray ';' some models emit between a string value and the next
    # structural token (observed on Opus: `"...";,`); conservative form first.
    yield re.sub(r'"\s*;\s*([,}\]])', r'"\1', chunk)
    # last resort: apply every repair together (single->double quotes, stray
    # ';' before , } ], then trailing commas) so an object with several minor
    # defects still parses instead of being discarded.
    deep = chunk.replace("'", '"')
    deep = re.sub(r";\s*([,}\]])", r"\1", deep)
    deep = re.sub(r",(\s*[}\]])", r"\1", deep)
    yield deep


def _balanced_objects(s: str):
    start = s.find("{")
    while start != -1:
        depth = 0
        in_str = False
        esc = False
        for i in range(start, len(s)):
            c = s[i]
            if in_str:
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == '"':
                    in_str = False
            else:
                if c == '"':
                    in_str = True
                elif c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        yield s[start : i + 1]
                        break
        start = s.find("{", start + 1)


def extract_json_object(text: str | None) -> dict[str, Any] | None:
    """Return the first parseable JSON object in ``text``, or None."""
    if not text:
        return None
    s = _strip_fences(text)
    try:
        obj = json.loads(s)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    for chunk in _balanced_objects(s):
        for repaired in _repairs(chunk):
            try:
                obj = json.loads(repaired)
            except Exception:
                continue
            if isinstance(obj, dict):
                return obj
    return None


def as_text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip() or default
    if isinstance(value, (list, tuple)):
        return "; ".join(as_text(v) for v in value if as_text(v)).strip() or default
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [as_text(v) for v in value if as_text(v)]
    if isinstance(value, tuple):
        return [as_text(v) for v in value if as_text(v)]
    text = as_text(value)
    if not text:
        return []
    if "\n" in text:
        return [ln.strip("-* \t") for ln in text.splitlines() if ln.strip("-* \t")]
    return [text]


_CONF_WORDS = {
    "very low": 0.15,
    "low": 0.3,
    "moderate": 0.5,
    "medium": 0.5,
    "high": 0.75,
    "very high": 0.9,
    "certain": 0.95,
}


def as_confidence(value: Any, default: float = 0.5) -> float:
    if isinstance(value, bool):
        return 0.85 if value else 0.2
    try:
        f = float(value)
    except (TypeError, ValueError):
        f = _CONF_WORDS.get(as_text(value).lower().strip(), default)
    if 1.0 < f <= 100.0:
        f = f / 100.0
    return max(0.0, min(1.0, f))


def coerce_deliberator(
    parsed: dict[str, Any] | None,
    *,
    persona: str,
    role: str,
    lens: str,
    model: str,
    raw_text: str,
    parse_ok: bool,
    valid_receipt_ids: set[str] | None = None,
    diff_files: set[str] | None = None,
) -> dict[str, Any]:
    """Build a complete deliberator record from (possibly partial) model JSON."""
    p = parsed or {}
    claim = as_text(p.get("claim"), default="") or _fallback_claim(role, raw_text)
    raw_citations = as_list(p.get("grounded_citations"))
    valid_citations, fabricated_citations = validate_grounded_citations(
        raw_citations,
        valid_receipt_ids=valid_receipt_ids,
        diff_files=diff_files,
    )
    veto_raw = bool(p.get("veto", False))
    veto_reason = as_text(p.get("veto_reason"), default="")
    # Unverified veto downgrade: a veto must state a concrete reason (and if
    # ground-truth IDs/files were provided, at least one valid grounded citation).
    if veto_raw and not veto_reason:
        veto_raw = False
    if veto_raw and (valid_receipt_ids or diff_files) and not valid_citations:
        # Downgrade ungrounded veto so hallucinated vetos do not spoof citations,
        # while marking parse/grounding weakness.
        veto_raw = False
    record: dict[str, Any] = {
        "persona": persona,
        "role": role,
        "lens": lens,
        "model": model,
        "claim": claim,
        "confidence": as_confidence(p.get("confidence"), default=0.5),
        "evidence": as_list(p.get("evidence")) or _fallback_list(raw_text),
        "assumptions": as_list(p.get("assumptions")),
        "falsifier": as_text(
            p.get("falsifier"),
            default="A concrete counterexample or contradicting source would falsify this view.",
        ),
        "user_agreement_risk": as_text(
            p.get("user_agreement_risk") or p.get("user_agreement"),
            default="Agreement is not evidence; weigh correctness above pleasing the user.",
        ),
        "best_counterargument": as_text(
            p.get("best_counterargument") or p.get("counterargument"),
            default="The opposite recommendation may hold if a load-bearing assumption is wrong.",
        ),
        "key_points": as_list(p.get("key_points")) or ([lens] if lens else []),
        "sources": as_list(p.get("sources")),
        "grounded_citations": valid_citations,
        "fabricated_citations": fabricated_citations,
        "veto": veto_raw,
        "veto_reason": veto_reason,
        "parse_ok": bool(parse_ok and parsed is not None and not fabricated_citations),
    }
    if fabricated_citations:
        record["confidence"] = min(record["confidence"], 0.40)
    if not record["parse_ok"]:
        # Honest degradation: keep the raw text visible, do not pretend confidence.
        record["confidence"] = min(record["confidence"], 0.35)
        record["raw"] = raw_text[:1200]
    return record


_RECEIPT_ID_RE = re.compile(r"^R\d+$", re.IGNORECASE)
_FILE_LINE_RE = re.compile(r"^([^\s:]+)(?::\d+(?:-\d+)?)?$")


def validate_grounded_citations(
    citations: list[str],
    *,
    valid_receipt_ids: set[str] | None = None,
    diff_files: set[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Verify grounded_citations against Stage 0 receipt IDs and diff file paths.

    Returns (valid_citations, fabricated_citations). If neither valid_receipt_ids
    nor diff_files is supplied (e.g. non-repo query), syntactic R<N> / file:line
    citations are preserved.
    """
    valid: list[str] = []
    fabricated: list[str] = []
    has_ground_truth = bool(valid_receipt_ids or diff_files)
    rids_by_upper = {r.upper(): r for r in (valid_receipt_ids or set())}
    dfiles = set(diff_files or set())

    for raw in citations:
        c = as_text(raw).strip()
        if not c:
            continue
        if c.upper() in rids_by_upper:
            valid.append(rids_by_upper[c.upper()])
            continue
        if _RECEIPT_ID_RE.match(c):
            if not has_ground_truth:
                valid.append(c.upper())
            else:
                fabricated.append(c)
            continue
        m = _FILE_LINE_RE.match(c)
        if m and ("/" in m.group(1) or "." in m.group(1)):
            fp = m.group(1).lstrip("./")
            if not has_ground_truth or fp in dfiles or any(df.endswith("/" + fp) or df == fp for df in dfiles):
                valid.append(c)
            else:
                fabricated.append(c)
            continue
        if has_ground_truth:
            fabricated.append(c)
        else:
            valid.append(c)
    return valid, fabricated


def coerce_arbiter(
    parsed: dict[str, Any] | None,
    *,
    raw_text: str,
    parse_ok: bool,
    fallback_verdict: str = "conditional",
) -> dict[str, Any]:
    p = parsed or {}
    verdict = as_text(p.get("verdict"), default=fallback_verdict).lower().strip() or fallback_verdict
    if verdict not in {"allow", "deny", "conditional", "revise", "approve", "reject"}:
        verdict = fallback_verdict
    record: dict[str, Any] = {
        "what_user_seems_to_want": as_text(p.get("what_user_seems_to_want"), default=""),
        "what_evidence_supports": as_text(p.get("what_evidence_supports"), default=""),
        "safest_reversible_path": as_text(p.get("safest_reversible_path"), default=""),
        "most_likely_wrong_point": as_text(p.get("most_likely_wrong_point"), default=""),
        "fastest_uncertainty_reducing_check": as_text(
            p.get("fastest_uncertainty_reducing_check") or p.get("fastest_check"), default=""
        ),
        "accuracy_ceiling_applied": bool(p.get("accuracy_ceiling_applied", False)),
        "accuracy_ceiling_reason": as_text(p.get("accuracy_ceiling_reason"), default=""),
        "verdict": verdict,
        "required_checks": as_list(p.get("required_checks")),
        "safe_alternative": as_text(p.get("safe_alternative"), default=""),
        "parse_ok": bool(parse_ok and parsed is not None),
    }
    if not record["parse_ok"]:
        record["raw"] = raw_text[:1500]
    return record


def has_required(parsed: dict[str, Any] | None, *, arbiter: bool = False) -> bool:
    if not isinstance(parsed, dict):
        return False
    required = ARBITER_REQUIRED_KEYS if arbiter else DELIBERATOR_REQUIRED_KEYS
    present = sum(1 for k in required if k in parsed)
    # Accept partial output: a clear majority of fields means the model engaged
    # with the contract (we coerce the rest) rather than returning prose.
    return present >= max(3, (len(required) * 2) // 3)


def _fallback_claim(role: str, raw_text: str) -> str:
    snippet = (raw_text or "").strip().splitlines()[0:1]
    head = snippet[0][:200] if snippet else ""
    return head or f"{role} produced no parseable claim."


def _fallback_list(raw_text: str) -> list[str]:
    txt = (raw_text or "").strip()
    return [txt[:500]] if txt else []
