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
import os
import re
import threading
from pathlib import Path
from typing import Any

from .schemas import ARBITER_REQUIRED_KEYS, DELIBERATOR_REQUIRED_KEYS, DELIBERATOR_VETO_KEYS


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


_DEFAULT_FALSIFIER = "A concrete counterexample or contradicting source would falsify this view."
_DEFAULT_USER_AGREEMENT_RISK = "Agreement is not evidence; weigh correctness above pleasing the user."
_DEFAULT_COUNTERARGUMENT = "The opposite recommendation may hold if a load-bearing assumption is wrong."


def _coerce_verification_requests(raw: Any) -> list[dict[str, str]]:
    if not isinstance(raw, (list, tuple)):
        return []
    out: list[dict[str, str]] = []
    for item in raw:
        if isinstance(item, dict):
            raw_id = (
                as_text(item.get("id"), default="").strip()
                or as_text(item.get("request_id"), default="").strip()
            )
            if raw_id == "?":
                raw_id = ""
            target = (
                as_text(item.get("target"), default="").strip()
                or as_text(item.get("file"), default="").strip()
            )
            instr = (
                as_text(item.get("instruction"), default="").strip()
                or as_text(item.get("check"), default="").strip()
                or as_text(item.get("claim"), default="").strip()
            )
            if not instr and (raw_id or target):
                instr = f"Verify {target or raw_id}"
            if not instr:
                continue
            check_type = (
                as_text(item.get("check_type"), default="").strip()
                or as_text(item.get("type"), default="").strip()
                or "runtime"
            )
            out.append({
                "id": raw_id,
                "target": target,
                "check_type": check_type,
                "instruction": instr,
                "falsifies": as_text(item.get("falsifies"), default="").strip(),
            })
        elif isinstance(item, str) and item.strip():
            out.append({
                "id": "",
                "target": "",
                "check_type": "runtime",
                "instruction": item.strip(),
                "falsifies": "",
            })
    return out


def canonicalize_verification_requests(deliberations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Canonicalize, deduplicate, and deterministically assign collision-free IDs to Stage 1 requests."""
    records: list[dict[str, Any]] = []
    by_instr: dict[str, list[dict[str, Any]]] = {}
    explicit_ids: set[str] = set()

    for d in deliberations or []:
        if not isinstance(d, dict):
            continue
        pid = str(d.get("persona") or d.get("role") or "critic").strip() or "critic"
        for req in _coerce_verification_requests(d.get("verification_requests")):
            instr = req["instruction"]
            norm_instr = re.sub(r"\s+", " ", instr).strip().lower()
            req_target_l = req["target"].strip().lower()
            req_ct_l = req["check_type"].strip().lower()
            rid = req["id"].strip()
            if rid == "?":
                rid = ""
            if rid:
                explicit_ids.add(rid)
            rec: dict[str, Any] | None = None
            req_fals_l = re.sub(r"\s+", " ", req["falsifies"]).strip().lower()
            for cand in by_instr.get(norm_instr, ()):
                if rid and cand["request_ids"] and rid not in cand["request_ids"]:
                    continue
                cand_fals_l = re.sub(r"\s+", " ", str(cand.get("falsifies") or "")).strip().lower()
                if cand_fals_l and req_fals_l and cand_fals_l != req_fals_l:
                    continue
                cand_target_l = cand["target"].strip().lower()
                same_explicit_id = bool(rid and rid in cand["request_ids"])
                if cand_target_l != req_target_l and not (same_explicit_id and (not cand_target_l or not req_target_l)):
                    continue
                cand_ct_l = cand["check_type"].strip().lower()
                if (
                    cand_ct_l
                    and req_ct_l
                    and cand_ct_l != "runtime"
                    and req_ct_l != "runtime"
                    and cand_ct_l != req_ct_l
                ):
                    continue
                rec = cand
                break
            if rec is None:
                rec = {
                    "item": instr,
                    "personas": [],
                    "kinds": ["verification_request"],
                    "request_ids": [],
                    "target": req["target"],
                    "check_type": req["check_type"],
                    "falsifies": req["falsifies"],
                }
                by_instr.setdefault(norm_instr, []).append(rec)
                records.append(rec)
            if not rec["target"] and req["target"]:
                rec["target"] = req["target"]
            if (not rec["check_type"] or rec["check_type"].strip().lower() == "runtime") and req["check_type"]:
                rec["check_type"] = req["check_type"]
            if req["falsifies"] and req["falsifies"] not in rec["falsifies"]:
                rec["falsifies"] = f"{rec['falsifies']}; {req['falsifies']}" if rec["falsifies"] else req["falsifies"]
            if pid and pid not in rec["personas"]:
                rec["personas"].append(pid)
            if rid and rid not in rec["request_ids"]:
                rec["request_ids"].append(rid)

    used_ids: set[str] = set()
    synth_counter = 1
    result: list[dict[str, Any]] = []
    for rec in records:
        rids: list[str] = rec["request_ids"]
        if rids:
            base_id = rids[0]
            cand_id = base_id
            suffix = 2
            while cand_id in used_ids or (cand_id != base_id and cand_id in explicit_ids):
                cand_id = f"{base_id}#{suffix}"
                suffix += 1
        else:
            while f"REQ-{synth_counter}" in used_ids or f"REQ-{synth_counter}" in explicit_ids:
                synth_counter += 1
            cand_id = f"REQ-{synth_counter}"
            synth_counter += 1
        used_ids.add(cand_id)
        rec["request_id"] = cand_id
        if rids and cand_id != rids[0]:
            rec["request_ids"] = [cand_id, *[r for r in rids if r != rids[0] and r != cand_id]]
        elif cand_id not in rids:
            rec["request_ids"] = [cand_id, *rids]
        result.append(rec)
    return result


def _coerce_findings(raw: Any) -> list[dict[str, Any]]:
    """Normalize structured critic findings without dropping valid evidence entries."""
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(raw):
        if isinstance(item, dict):
            fid = as_text(item.get("id"), default=f"F{idx + 1}")
            sev = as_text(item.get("severity"), default="warning").lower() or "warning"
            line_raw = item.get("line", "")
            line_val: int | str = line_raw if isinstance(line_raw, int) else as_text(line_raw, default="")
            out.append({
                "id": fid,
                "severity": sev,
                "category": as_text(item.get("category"), default=""),
                "file": as_text(item.get("file"), default=""),
                "line": line_val,
                "claim": as_text(item.get("claim"), default=""),
                "evidence_quote": as_text(item.get("evidence_quote") or item.get("evidence"), default=""),
                "verified_by": as_text(item.get("verified_by"), default=""),
                "fix_action": as_text(item.get("fix_action"), default=""),
            })
        elif isinstance(item, str) and item.strip():
            out.append({
                "id": f"F{idx + 1}",
                "severity": "warning",
                "category": "",
                "file": "",
                "line": "",
                "claim": item.strip(),
                "evidence_quote": "",
                "verified_by": "",
                "fix_action": "",
            })
    return out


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
    repo_root: str | None = None,
) -> dict[str, Any]:
    """Build a complete deliberator record from (possibly partial) model JSON."""
    p = parsed or {}
    claim = as_text(p.get("claim"), default="") or _fallback_claim(role, raw_text)
    raw_citations = as_list(p.get("grounded_citations"))
    valid_citations, fabricated_citations = validate_grounded_citations(
        raw_citations,
        valid_receipt_ids=valid_receipt_ids,
        diff_files=diff_files,
        repo_root=repo_root,
    )
    veto_raw = bool(p.get("veto", False))
    veto_reason = as_text(p.get("veto_reason"), default="")
    # Unverified veto downgrade: a veto must state a concrete reason (and if
    # ground-truth IDs/files were provided, at least one valid grounded citation).
    if veto_raw and not veto_reason:
        veto_raw = False
    if veto_raw and (valid_receipt_ids or diff_files or repo_root) and not valid_citations:
        # Downgrade ungrounded veto so hallucinated vetos do not spoof citations,
        # while marking parse/grounding weakness.
        veto_raw = False
    raw_falsifier = as_text(p.get("falsifier"))
    raw_user_agreement = as_text(p.get("user_agreement_risk") or p.get("user_agreement"))
    raw_counterargument = as_text(p.get("best_counterargument") or p.get("counterargument"))
    raw_evidence = as_list(p.get("evidence"))
    coerced_fields: list[str] = []
    if not raw_evidence:
        coerced_fields.append("evidence")
    if not raw_falsifier:
        coerced_fields.append("falsifier")
    if not raw_user_agreement:
        coerced_fields.append("user_agreement_risk")
    if not raw_counterargument:
        coerced_fields.append("best_counterargument")
    record: dict[str, Any] = {
        "persona": persona,
        "role": role,
        "lens": lens,
        "model": model,
        "claim": claim,
        "confidence": as_confidence(p.get("confidence"), default=0.5),
        "evidence": raw_evidence or _fallback_list(raw_text),
        "assumptions": as_list(p.get("assumptions")),
        "falsifier": raw_falsifier or _DEFAULT_FALSIFIER,
        "user_agreement_risk": raw_user_agreement or _DEFAULT_USER_AGREEMENT_RISK,
        "best_counterargument": raw_counterargument or _DEFAULT_COUNTERARGUMENT,
        "key_points": as_list(p.get("key_points")) or ([lens] if lens else []),
        "sources": as_list(p.get("sources")),
        "findings": _coerce_findings(p.get("findings")),
        "verification_requests": _coerce_verification_requests(p.get("verification_requests")),
        "checked_and_clear": as_list(p.get("checked_and_clear")),
        "grounded_citations": valid_citations,
        "fabricated_citations": fabricated_citations,
        "has_fabricated_citations": bool(fabricated_citations),
        "veto": veto_raw,
        "veto_reason": veto_reason,
        "parse_ok": bool(parse_ok and parsed is not None),
    }
    if p.get("verdict"):
        record["verdict"] = as_text(p.get("verdict"), default="").lower()
    if coerced_fields:
        record["coerced_fields"] = coerced_fields
    if fabricated_citations:
        record["confidence"] = min(record["confidence"], 0.40)
    if "tool_calls" in p:
        record["tool_calls"] = p["tool_calls"]
    if "tool_calls_verified" in p:
        record["tool_calls_verified"] = bool(p["tool_calls_verified"])
    if "prompt_truncated" in p:
        record["prompt_truncated"] = bool(p["prompt_truncated"])
    if not record["parse_ok"]:
        # Honest degradation: keep the raw text visible, do not pretend confidence.
        record["confidence"] = min(record["confidence"], 0.35)
        record["raw"] = raw_text[:1200]
    return record


_RECEIPT_ID_RE = re.compile(r"^R\d+$", re.IGNORECASE)
_FILE_LINE_RE = re.compile(r"^([^\s:]+)(?::(\d+)(?:-(\d+))?(?:,\s*(\d+)(?:-(\d+))?)*)?$")
_FILE_LINE_PREFIX_RE = re.compile(
    r"^([^\s:]+:\d+(?:-\d+)?(?:,\s*\d+(?:-\d+)?)*)(?:\s*:\s+.*|\s+\(.*\)|\s+[—-]\s+.*)?$"
)
_LINE_RANGE_RE = re.compile(r"(\d+)(?:-(\d+))?")
_FILE_LINE_COUNT_LOCK = threading.Lock()
_FILE_LINE_COUNT_CACHE: dict[tuple[str, int, int], int] = {}


def _file_line_count(cand: Path) -> int:
    try:
        st = cand.stat()
    except OSError:
        return 0
    key = (str(cand), st.st_mtime_ns, st.st_size)
    with _FILE_LINE_COUNT_LOCK:
        cached = _FILE_LINE_COUNT_CACHE.get(key)
    if cached is not None:
        return cached
    try:
        with cand.open("r", encoding="utf-8", errors="replace") as fh:
            count = sum(1 for _ in fh)
    except OSError:
        return 0
    with _FILE_LINE_COUNT_LOCK:
        if len(_FILE_LINE_COUNT_CACHE) >= 512:
            _FILE_LINE_COUNT_CACHE.clear()
        _FILE_LINE_COUNT_CACHE[key] = count
    return count


def validate_grounded_citations(
    citations: list[str],
    *,
    valid_receipt_ids: set[str] | None = None,
    diff_files: set[str] | None = None,
    repo_root: str | None = None,
    workdir: str | None = None,
) -> tuple[list[str], list[str]]:
    """Verify grounded_citations against Stage 0 receipt IDs, diff files, and repo files.

    Returns (valid_citations, fabricated_citations). If neither valid_receipt_ids
    nor diff_files is supplied (e.g. non-repo query), syntactic R<N> / file:line
    citations are preserved.
    """
    valid: list[str] = []
    fabricated: list[str] = []
    eff_root = repo_root or workdir
    root_path = Path(eff_root).expanduser().resolve() if eff_root else None
    has_ground_truth = bool(valid_receipt_ids or diff_files or root_path is not None)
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
        c_norm = c
        if m is None:
            m_pref = _FILE_LINE_PREFIX_RE.match(c)
            if m_pref is not None:
                c_norm = m_pref.group(1)
                m = _FILE_LINE_RE.match(c_norm)
        if m and (
            "/" in m.group(1)
            or "." in m.group(1)
            or (
                root_path is not None
                and not os.path.isabs(m.group(1))
                and ".." not in Path(m.group(1)).parts
                and (root_path / m.group(1)).is_file()
            )
            or m.group(1) in dfiles
        ):
            raw_fp = m.group(1)
            if ".." in Path(raw_fp).parts:
                fabricated.append(c)
                continue
            fp = raw_fp
            while fp.startswith("./"):
                fp = fp[2:]
            in_diff = fp in dfiles or any(df.endswith("/" + fp) or df == fp for df in dfiles)
            resolved_cand: Path | None = None
            in_repo = False
            if root_path is not None:
                try:
                    cand = Path(raw_fp).expanduser().resolve() if os.path.isabs(raw_fp) else (root_path / fp).resolve()
                    if cand.is_relative_to(root_path) and cand.is_file():
                        resolved_cand = cand
                        if not dfiles or ":" in c_norm:
                            in_repo = True
                except (OSError, ValueError):
                    in_repo = False
            lines_ok = True
            if ":" in c_norm and resolved_cand is not None:
                total_lines = _file_line_count(resolved_cand)
                line_spec = c_norm.split(":", 1)[1]
                for lm in _LINE_RANGE_RE.finditer(line_spec):
                    start = int(lm.group(1))
                    end = int(lm.group(2)) if lm.group(2) is not None else start
                    if start < 1 or end < start or end > total_lines:
                        lines_ok = False
                        break
            if not lines_ok:
                fabricated.append(c)
            elif not has_ground_truth or in_diff or in_repo:
                valid.append(c_norm)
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
    if isinstance(p.get("forensic_audit"), dict):
        record["forensic_audit"] = p["forensic_audit"]
    if isinstance(p.get("finding_dispositions"), list):
        record["finding_dispositions"] = p["finding_dispositions"]
    if isinstance(p.get("autonomous_decisions"), list):
        record["autonomous_decisions"] = [
            item for item in p["autonomous_decisions"] if isinstance(item, dict)
        ]
    if isinstance(p.get("dropped_bugs"), list):
        record["dropped_bugs"] = p["dropped_bugs"]
    if isinstance(p.get("false_positives"), list):
        record["false_positives"] = p["false_positives"]
    fix_plan = p.get("fix_plan") if p.get("fix_plan") is not None else p.get("re_plan")
    if fix_plan is not None:
        record["fix_plan"] = fix_plan if isinstance(fix_plan, list) else as_text(fix_plan, default="")
    if "tool_calls" in p:
        record["tool_calls"] = p["tool_calls"]
    if "tool_calls_verified" in p:
        record["tool_calls_verified"] = bool(p["tool_calls_verified"])
    if "prompt_truncated" in p:
        record["prompt_truncated"] = bool(p["prompt_truncated"])
    if not record["parse_ok"]:
        record["raw"] = raw_text[:1500]
    return record


def has_required(
    parsed: dict[str, Any] | None,
    *,
    arbiter: bool = False,
    require_veto_keys: bool = False,
) -> bool:
    if not isinstance(parsed, dict):
        return False
    required = ARBITER_REQUIRED_KEYS if arbiter else DELIBERATOR_REQUIRED_KEYS
    present = sum(1 for k in required if k in parsed)
    # Accept partial output: a clear majority of fields means the model engaged
    # with the contract (we coerce the rest) rather than returning prose.
    if present < max(3, (len(required) * 2) // 3):
        return False
    if not arbiter and (require_veto_keys or parsed.get("veto") is True):
        return all(k in parsed for k in DELIBERATOR_VETO_KEYS)
    return True


def _fallback_claim(role: str, raw_text: str) -> str:
    snippet = (raw_text or "").strip().splitlines()[0:1]
    head = snippet[0][:200] if snippet else ""
    return head or f"{role} produced no parseable claim."


def _fallback_list(raw_text: str) -> list[str]:
    txt = (raw_text or "").strip()
    return [txt[:500]] if txt else []
