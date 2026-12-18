"""Deterministic 0-token Provenance & Citation/Quote Forensic Verifier (Council v2.0).

Replaces the 3 to 5 LLM forensic-auditor subagents completely:
  - Programmatically validates every ``file:line`` and ``file:start-end`` citation
    in ``grounded_citations[]`` and ``findings[]`` against the files on disk.
  - Verifies ``evidence_quote`` substrings against the cited lines (distinguishing
    exact verbatim match, whitespace-only ``MINOR_CITATION_SLIP``, and invented
    ``FABRICATED_CITATION``).
  - Cross-checks Stage 0 counts mentioned in critic claims/evidence against
    ``stage0_report`` receipts (preventing hallucinated test counts).
  - Validates Stage 2 Verifier manifest entries (``CONFIRMED_PASS`` / ``CONFIRMED_DEFECT``)
    against the Verifier's ``tmux``/tool log and artifact paths on disk.
  - Emits ``critic_session_audits`` entries ready for ``adjudicate_verdicts``.
"""
from __future__ import annotations

import json
import logging
import os
import re
import stat
from collections import deque
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .parsing import canonicalize_verification_requests, validate_grounded_citations

logger = logging.getLogger(__name__)

_LINE_REF_RE = re.compile(r"^([^\s:]+):(\d+)(?:-(\d+))?$")
_TEST_COUNT_RE = re.compile(r"\b(\d+)\s+passed\b", re.IGNORECASE)
_SKIP_COUNT_RE = re.compile(r"\b(\d+)\s+skipped\b", re.IGNORECASE)


def _normalize_ws(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip())


def _normalize_code_ws(text: str) -> str:
    """Collapse delimiter whitespace and trailing commas outside quoted strings and # comments."""
    if not text or not text.strip():
        return ""
    parts: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    in_comment = False
    escaped = False

    def _flush_unquoted() -> None:
        if not buf:
            return
        seg = _normalize_ws("".join(buf))
        buf.clear()
        if not seg:
            return
        seg = re.sub(r"\s*([(\[{)\]},])\s*", r"\1", seg)
        seg = re.sub(r",([)\]}])", r"\1", seg)
        parts.append(seg)

    def _flush_comment(trailing_nl: bool) -> None:
        if not buf:
            return
        seg = _normalize_ws("".join(buf))
        buf.clear()
        if seg:
            parts.append(seg + (" " if trailing_nl else ""))

    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote is not None:
            buf.append(ch)
            if len(quote) == 1 and ch == "\n":
                parts.append("".join(buf))
                buf.clear()
                quote = None
                escaped = False
            elif escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif len(quote) == 3 and text.startswith(quote, i):
                buf.append(text[i + 1 : i + 3])
                i += 2
                parts.append("".join(buf))
                buf.clear()
                quote = None
            elif len(quote) == 1 and ch == quote:
                parts.append("".join(buf))
                buf.clear()
                quote = None
        elif in_comment:
            if ch == "\n":
                _flush_comment(trailing_nl=True)
                in_comment = False
            else:
                buf.append(ch)
        elif ch == "#":
            _flush_unquoted()
            in_comment = True
            buf.append(ch)
        elif text.startswith('"""', i) or text.startswith("'''", i):
            _flush_unquoted()
            quote = text[i : i + 3]
            buf.append(quote)
            i += 2
        elif ch in ("'", '"'):
            _flush_unquoted()
            quote = ch
            buf.append(ch)
        else:
            buf.append(ch)
        i += 1

    if quote is not None:
        parts.append("".join(buf))
    elif in_comment:
        _flush_comment(trailing_nl=False)
    else:
        _flush_unquoted()
    return "".join(parts)


def _read_file_lines(path: Path) -> list[str] | None:
    if not path.is_file():
        return None
    try:
        raw = path.read_bytes()
        if b"\x00" in raw[:4096]:
            return None
        return raw.decode("utf-8", errors="replace").splitlines()
    except OSError:
        return None


def _check_quote_against_file(
    repo: Path,
    rel_file: str,
    line_spec: int | str,
    quote: str,
) -> tuple[str, str]:
    """Return ``(status, detail)`` where status in ``{'ok', 'minor_slip', 'fabricated', 'unchecked'}``."""
    if not rel_file:
        return "unchecked", ""
    target = (repo / rel_file) if not os.path.isabs(rel_file) else Path(rel_file)
    try:
        target = target.resolve()
        repo_res = repo.resolve()
        if not target.is_relative_to(repo_res):
            return "fabricated", f"path outside repo: {rel_file}"
    except (OSError, ValueError):
        return "fabricated", f"invalid path: {rel_file}"

    lines = _read_file_lines(target)
    if lines is None:
        return "fabricated", f"missing or unreadable file: {rel_file}"
    total = len(lines)

    start_ln = 1
    end_ln = total
    if isinstance(line_spec, int) and line_spec > 0:
        if line_spec > total:
            return "fabricated", f"line {line_spec} out of bounds for {rel_file} ({total} lines)"
        start_ln = max(1, line_spec - 3)
        end_ln = min(total, line_spec + 12)
    elif isinstance(line_spec, str) and line_spec.strip():
        m = re.match(r"^(\d+)(?:-(\d+))?$", line_spec.strip())
        if m:
            s = int(m.group(1))
            e = int(m.group(2) or s)
            if s < 1 or e < s or e > total:
                return "fabricated", f"line range {line_spec} out of bounds for {rel_file} ({total} lines)"
            start_ln = max(1, s - 3)
            end_ln = min(total, e + 12)

    q = (quote or "").strip()
    if not q or len(q) < 4:
        return "ok", ""

    window = "\n".join(lines[start_ln - 1 : end_ln])
    if q in window:
        return "ok", ""
    if _normalize_ws(q) in _normalize_ws(window):
        return "minor_slip", f"whitespace normalization slip at {rel_file}:{line_spec}"
    if _normalize_code_ws(q) in _normalize_code_ws(window):
        return "minor_slip", f"multiline/delimiter whitespace collapsed at {rel_file}:{line_spec}"

    # Check semicolon-collapsed single-line Python paraphrases (e.g. `try: x; y except E: z`)
    semi_norm_q = _normalize_code_ws(q.replace(";", " "))
    if semi_norm_q and len(semi_norm_q) >= 12 and semi_norm_q in _normalize_code_ws(window):
        return "minor_slip", f"semicolon/multiline whitespace collapsed at {rel_file}:{line_spec}"

    # Check whole file for off-by-N line-number slip vs truly invented quote
    full_text = "\n".join(lines)
    if q in full_text or _normalize_ws(q) in _normalize_ws(full_text):
        return "minor_slip", f"quote found elsewhere in {rel_file} (line-number off-by-N slip vs {line_spec})"
    norm_full_code = _normalize_code_ws(full_text)
    if _normalize_code_ws(q) in norm_full_code or (semi_norm_q and len(semi_norm_q) >= 12 and semi_norm_q in norm_full_code):
        return "minor_slip", f"quote found elsewhere in {rel_file} (multiline/delimiter whitespace collapsed vs {line_spec})"

    # Support unified-diff hunk quotes (`+ ...` / `- ...`): keep post-image (`+` and context) lines and match working tree
    q_lines = q.splitlines()
    if any(ln.lstrip().startswith(("+", "-")) for ln in q_lines):
        post_lines = [
            (ln[1:] if ln.startswith("+") else (ln.lstrip()[1:] if ln.lstrip().startswith("+") else ln))
            for ln in q_lines
            if not ln.startswith("---")
            and not ln.startswith("+++")
            and not ln.startswith("@@")
            and not ln.startswith("-")
            and not ln.lstrip().startswith("-")
        ]
        post_q = "\n".join(pl for pl in post_lines if pl.strip()).strip()
        if len("".join(post_q.split())) >= 8 and _normalize_code_ws(post_q) in norm_full_code:
            return "minor_slip", f"unified-diff quote post-image verified in {rel_file} (vs {line_spec})"

    # Support ellipsis-joined quotes (`...` or `\u2026`): verify ordered presence of >=6-char segments within bounded proximity
    if "..." in q or "\u2026" in q:
        ellipsis_parts = [p.strip() for p in re.split(r"\.\.\.|\u2026", q) if p.strip()]
        if ellipsis_parts and all(len("".join(p.split())) >= 6 for p in ellipsis_parts):
            bound_lines = lines[max(0, start_ln - 18) : min(total, end_ln + 68)] if start_ln > 1 or end_ln < total else lines
            bound_text = "\n".join(bound_lines)
            norm_bound = _normalize_code_ws(bound_text)
            pos = 0
            first_idx = -1
            last_end = 0
            all_found = True
            for part in ellipsis_parts:
                np = _normalize_code_ws(part)
                idx = norm_bound.find(np, pos)
                if idx == -1:
                    all_found = False
                    break
                if first_idx == -1:
                    first_idx = idx
                last_end = idx + len(np)
                pos = last_end
            if all_found and first_idx != -1 and (last_end - first_idx) <= 4000:
                return "minor_slip", f"ellipsis-joined quote verified in {rel_file} (vs {line_spec})"

    return "fabricated", f"quote not found in {rel_file}: {q[:80]!r}"


_BINARY_TRUNC_RE = re.compile(r"<truncated\s+\d+\s+bytes>", re.IGNORECASE)


def _extract_stage0_counts(stage0_report: dict[str, Any]) -> tuple[set[int], set[int]]:
    from . import deliberation as _delib

    passed_nums: set[int] = set()
    skipped_nums: set[int] = set()
    for r in stage0_report.get("receipts") or []:
        if not isinstance(r, dict):
            continue
        if r.get("trusted") is False:
            continue
        if _delib._classify_receipt_category(r) != "test":
            continue
        blob = f"{r.get('stdout_tail', '')}\n{r.get('stderr_tail', '')}"
        for m in _TEST_COUNT_RE.finditer(blob):
            passed_nums.add(int(m.group(1)))
        for m in _SKIP_COUNT_RE.finditer(blob):
            skipped_nums.add(int(m.group(1)))
    return passed_nums, skipped_nums


def _collect_json_strings(
    obj: Any,
    out: list[str],
    *,
    depth: int = 0,
    parse_depth: int = 0,
) -> None:
    if depth > 12:
        return
    if isinstance(obj, str):
        out.append(obj)
        s = obj.strip()
        if (
            parse_depth < 3
            and ((s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")))
        ):
            try:
                nested = json.loads(s)
            except (ValueError, TypeError):
                nested = None
            if nested is not None:
                _collect_json_strings(nested, out, depth=depth + 1, parse_depth=parse_depth + 1)
    elif isinstance(obj, dict):
        for v in obj.values():
            _collect_json_strings(v, out, depth=depth + 1, parse_depth=parse_depth)
    elif isinstance(obj, list):
        for item in obj:
            _collect_json_strings(item, out, depth=depth + 1, parse_depth=parse_depth)


_TOOL_OUTPUT_KEYS = frozenset({
    "output",
    "stdout",
    "stderr",
    "result",
    "content",
    "aggregated_output",
})
_AGY_COMPLETED_STATES = frozenset({"DONE", "COMPLETED", "SUCCESS"})
_STRUCTURED_PROVIDER_MAP: dict[str, str] = {
    "agy": "agy",
    "antigravity": "agy",
    "codex": "codex",
    "codex-cli": "codex",
    "claude": "claude",
    "claude-cli": "claude",
    "claude-code": "claude",
}


def _collect_tool_output_fields(mapping: dict[str, Any], out: list[str]) -> None:
    for key, val in mapping.items():
        if key in _TOOL_OUTPUT_KEYS:
            _collect_json_strings(val, out)


def _is_agy_init_record(o: dict[str, Any]) -> bool:
    return str(o.get("event") or "") == "init" and ("conversation_id" in o or "init" in o)


def _is_codex_header_record(o: dict[str, Any]) -> bool:
    return str(o.get("type") or "") == "thread.started" and bool(str(o.get("thread_id") or "").strip())


def _is_claude_header_record(o: dict[str, Any]) -> bool:
    return str(o.get("type") or "") == "system" and (
        str(o.get("subtype") or "") == "init" or bool(str(o.get("session_id") or "").strip())
    )


def _detect_header_family(o: dict[str, Any], *, allowed_family: str = "") -> str:
    if allowed_family in {"", "agy"} and _is_agy_init_record(o):
        return "agy"
    if allowed_family in {"", "codex"} and _is_codex_header_record(o):
        return "codex"
    if allowed_family in {"", "claude"} and _is_claude_header_record(o):
        return "claude"
    return ""


def _open_private_log(path: Path):
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
    except OSError:
        os.close(fd)
        return None
    if (
        not stat.S_ISREG(st.st_mode)
        or st.st_uid != os.geteuid()
        or st.st_nlink != 1
        or (st.st_mode & 0o002) != 0
    ):
        os.close(fd)
        return None
    return os.fdopen(fd, "rb")


def _extract_expected_request_ids(deliberations: list[dict[str, Any]]) -> list[str]:
    """Collect canonical Stage 1 critic verification_requests IDs matching build_brief_attributed."""
    return [entry["request_id"] for entry in canonicalize_verification_requests(deliberations)]


def _default_audit_root() -> Path:
    from .paths import get_paths

    return get_paths().audit_dir.resolve()


def _is_confined_path(
    cand: Path,
    allowed_roots: list[Path],
    *,
    reject_root: Path | None = None,
    reject_symlinks: bool = False,
) -> bool:
    if not cand.is_absolute():
        return False
    if reject_symlinks and ".." in cand.parts:
        return False
    try:
        if reject_symlinks and cand.is_symlink():
            return False
        resolved = cand.resolve()
    except OSError:
        return False
    if reject_root is not None:
        try:
            rr = reject_root.resolve()
            if resolved == rr or resolved.is_relative_to(rr):
                return False
        except OSError:
            return False
    for ar in allowed_roots:
        try:
            ar_res = ar.resolve()
            if resolved == ar_res or resolved.is_relative_to(ar_res):
                if reject_symlinks:
                    cur = cand
                    while True:
                        if cur.is_symlink():
                            return False
                        if cur.resolve() == ar_res:
                            break
                        if cur.parent == cur:
                            return False
                        cur = cur.parent
                return True
        except OSError:
            continue
    return False


def _read_tail_complete_lines(
    fh,
    size: int,
    max_bytes: int,
) -> bytes:
    """Read up to ``max_bytes`` bytes of complete newline-delimited lines ending near EOF."""
    if max_bytes <= 0 or size <= 0:
        return b""
    seek_pos = max(0, size - max_bytes)
    if seek_pos == 0:
        fh.seek(0)
        return fh.read(max_bytes)

    fh.seek(seek_pos - 1)
    raw_tail = fh.read(max_bytes + 1)
    if raw_tail[:1] == b"\n":
        return raw_tail[1:]
    raw_body = raw_tail[1:]
    nl_idx = raw_body.find(b"\n")
    if nl_idx != -1 and nl_idx + 1 < len(raw_body):
        return raw_body[nl_idx + 1 :]

    # Tail seek landed inside an oversized final line (>max_bytes).
    # Walk backward from seek_pos in bounded chunks past consecutive >max_bytes lines
    # to recover complete lines <= max_bytes.
    walk_limit = min(seek_pos, max(max_bytes * 4, 1024 * 1024))
    chunk_size = 65536
    end_off = seek_pos
    min_pos = seek_pos - walk_limit
    while end_off > min_pos:
        pos = end_off
        line_end = -1
        while pos > min_pos:
            read_start = max(min_pos, pos - chunk_size)
            fh.seek(read_start)
            chunk = fh.read(pos - read_start)
            rel = chunk.rfind(b"\n")
            if rel != -1:
                line_end = read_start + rel + 1
                break
            pos = read_start
        if line_end <= 0:
            return b""
        read_start = max(0, line_end - max_bytes - 1)
        fh.seek(read_start)
        candidate = fh.read(line_end - read_start)
        if read_start == 0:
            if len(candidate) <= max_bytes:
                return candidate
            nl = candidate.find(b"\n")
            while nl != -1 and len(candidate) - (nl + 1) > max_bytes:
                nl = candidate.find(b"\n", nl + 1)
            if nl != -1 and nl + 1 < len(candidate):
                return candidate[nl + 1 :]
            # First line itself exceeded max_bytes; keep advancing or return b""
            return b""
        if candidate[:1] == b"\n":
            return candidate[1:]
        first_nl = candidate.find(b"\n")
        if first_nl != -1 and first_nl + 1 < len(candidate):
            return candidate[first_nl + 1 :]
        end_off = line_end - 1
    return b""


def _read_log_bounded(
    path: Path,
    max_bytes: int = 32 * 1024 * 1024,
    *,
    provider: str = "",
) -> str:
    norm_p = (provider or "").strip().lower()
    allowed_family = _STRUCTURED_PROVIDER_MAP.get(norm_p)
    if not allowed_family:
        return ""
    try:
        fh = _open_private_log(path)
        if fh is None:
            return ""
        with fh:
            size = os.fstat(fh.fileno()).st_size
            if size <= max_bytes:
                text = fh.read(max_bytes).decode("utf-8", errors="replace")
                for ln in text.split("\n"):
                    s = ln.strip()
                    if not s.startswith("{"):
                        continue
                    try:
                        obj = json.loads(s)
                    except (ValueError, TypeError):
                        continue
                    if isinstance(obj, dict) and _detect_header_family(obj, allowed_family=allowed_family) == allowed_family:
                        return text
                return ""

            header_line = ""
            head_scan_limit = min(max(max_bytes, 1024 * 1024), 4 * 1024 * 1024)
            scanned = 0
            while scanned < head_scan_limit:
                raw_line = fh.readline(head_scan_limit - scanned)
                if not raw_line:
                    break
                scanned += len(raw_line)
                if not raw_line.endswith(b"\n") and scanned >= head_scan_limit:
                    break
                s = raw_line.decode("utf-8", errors="replace").strip()
                if not s.startswith("{"):
                    continue
                try:
                    obj = json.loads(s)
                except (ValueError, TypeError):
                    continue
                if isinstance(obj, dict) and _detect_header_family(obj, allowed_family=allowed_family) == allowed_family:
                    header_line = s
                    break

            if not header_line:
                return ""
            raw_tail = _read_tail_complete_lines(fh, size, max_bytes)
            tail = raw_tail.decode("utf-8", errors="replace")
            if header_line not in tail[: len(header_line) + 16]:
                return f"{header_line}\n{tail}" if tail else header_line
            return tail
    except OSError:
        return ""


def _extract_searchable_from_lines(
    lines: Iterable[str],
    *,
    provider: str = "",
    max_chars: int = 32 * 1024 * 1024,
) -> str:
    bound_family = _STRUCTURED_PROVIDER_MAP.get((provider or "").strip().lower())
    if not bound_family:
        return ""

    seen_header = False
    tool_parts: deque[str] = deque()
    total_chars = 0

    for line in lines:
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            o = json.loads(s)
        except (ValueError, TypeError):
            continue
        if not isinstance(o, dict):
            continue

        if not seen_header:
            if _detect_header_family(o, allowed_family=bound_family) == bound_family:
                seen_header = True
            continue

        extracted: list[str] = []
        if bound_family == "agy":
            if str(o.get("event") or "") == "step_update":
                su = o.get("step_update")
                if isinstance(su, dict) and str(su.get("step_type") or "") == "tool":
                    st_val = str(su.get("state") or "").strip().upper()
                    if st_val in _AGY_COMPLETED_STATES:
                        ti = su.get("tool_info")
                        if isinstance(ti, dict):
                            _collect_tool_output_fields(ti, extracted)
                        _collect_tool_output_fields(
                            {k: v for k, v in su.items() if k != "tool_info"},
                            extracted,
                        )
        elif bound_family == "codex":
            if str(o.get("type") or "") == "item.completed":
                item = o.get("item")
                if isinstance(item, dict) and str(item.get("type") or "") in {
                    "command_execution",
                    "mcp_tool_call",
                    "file_change",
                }:
                    _collect_tool_output_fields({k: v for k, v in item.items() if k != "result"}, extracted)
                    res_obj = item.get("result")
                    if isinstance(res_obj, dict):
                        _collect_tool_output_fields(res_obj, extracted)
        elif bound_family == "claude" and str(o.get("type") or "") == "user":
            msg = o.get("message")
            if isinstance(msg, dict) and isinstance(msg.get("content"), list):
                for blk in msg["content"]:
                    if isinstance(blk, dict) and str(blk.get("type") or "") == "tool_result":
                        _collect_tool_output_fields(blk, extracted)

        dedup_record_parts = list(dict.fromkeys(a for a in extracted if a))
        if dedup_record_parts:
            rec_joined = "\n".join(dedup_record_parts)
            tool_parts.append(rec_joined)
            total_chars += len(rec_joined)
        while len(tool_parts) > 1 and total_chars - len(tool_parts[0]) >= max_chars:
            total_chars -= len(tool_parts.popleft())
        if tool_parts and total_chars > max_chars:
            overflow = total_chars - max_chars
            tool_parts[0] = tool_parts[0][overflow:]
            total_chars = max_chars

    return "\n\x00RECORD_BOUNDARY\x00\n".join(tool_parts)


def _extract_searchable_from_file(
    path: Path,
    *,
    provider: str = "",
    max_bytes: int = 32 * 1024 * 1024,
    max_line_bytes: int = 8 * 1024 * 1024,
    max_chars: int = 32 * 1024 * 1024,
) -> str:
    bound_family = _STRUCTURED_PROVIDER_MAP.get((provider or "").strip().lower())
    if not bound_family:
        return ""
    try:
        fh = _open_private_log(path)
        if fh is None:
            return ""
        with fh:
            size = os.fstat(fh.fileno()).st_size
            if size <= max_bytes:
                lines: list[str] = []
                read_bytes = 0
                while read_bytes < max_bytes:
                    raw = fh.readline(min(max_line_bytes + 1, max_bytes - read_bytes))
                    if not raw:
                        break
                    read_bytes += len(raw)
                    if len(raw) > max_line_bytes:
                        while not raw.endswith(b"\n") and read_bytes < max_bytes:
                            more = fh.readline(min(max_line_bytes + 1, max_bytes - read_bytes))
                            if not more:
                                break
                            read_bytes += len(more)
                            raw = more
                        continue
                    lines.append(raw.decode("utf-8", errors="replace"))
                return _extract_searchable_from_lines(lines, provider=provider, max_chars=max_chars)

            # Bounded head scan for provider init header, then bounded tail read for newest outputs
            header_line = ""
            head_scan_limit = min(max(max_bytes, 1024 * 1024), 4 * 1024 * 1024)
            scanned = 0
            while scanned < head_scan_limit:
                raw_line = fh.readline(head_scan_limit - scanned)
                if not raw_line:
                    break
                scanned += len(raw_line)
                if not raw_line.endswith(b"\n") and scanned >= head_scan_limit:
                    break
                s = raw_line.decode("utf-8", errors="replace").strip()
                if not s.startswith("{"):
                    continue
                try:
                    obj = json.loads(s)
                except (ValueError, TypeError):
                    continue
                if isinstance(obj, dict) and _detect_header_family(obj, allowed_family=bound_family) == bound_family:
                    header_line = s
                    break
            if not header_line:
                return ""
            raw_tail = _read_tail_complete_lines(fh, size, max_bytes)
            tail_lines = [
                raw_ln.decode("utf-8", errors="replace")
                for raw_ln in raw_tail.split(b"\n")
                if raw_ln and len(raw_ln) <= max_line_bytes
            ]
            return _extract_searchable_from_lines(
                [header_line, *tail_lines],
                provider=provider,
                max_chars=max_chars,
            )
    except OSError:
        return ""


def _extract_log_searchable_text(log_text: str, *, provider: str = "") -> str:
    if not log_text:
        return ""
    return _extract_searchable_from_lines(log_text.split("\n"), provider=provider)


def _inspect_private_log(
    path: Path,
    *,
    provider: str = "",
    max_bytes: int = 32 * 1024 * 1024,
    max_line_bytes: int = 8 * 1024 * 1024,
    max_chars: int = 32 * 1024 * 1024,
) -> tuple[bool, str]:
    """Validate provider stream header and extract tool outputs from ONE private descriptor."""
    bound_family = _STRUCTURED_PROVIDER_MAP.get((provider or "").strip().lower())
    if not bound_family:
        return False, ""
    head_scan_limit = min(max(max_bytes, 1024 * 1024), 4 * 1024 * 1024)
    try:
        fh = _open_private_log(path)
        if fh is None:
            return False, ""
        with fh:
            size = os.fstat(fh.fileno()).st_size
            if size <= max_bytes:
                lines: list[str] = []
                read_bytes = 0
                has_header = False
                while read_bytes < max_bytes:
                    raw = fh.readline(min(max_line_bytes + 1, max_bytes - read_bytes))
                    if not raw:
                        break
                    read_bytes += len(raw)
                    if len(raw) > max_line_bytes:
                        while not raw.endswith(b"\n") and read_bytes < max_bytes:
                            more = fh.readline(min(max_line_bytes + 1, max_bytes - read_bytes))
                            if not more:
                                break
                            read_bytes += len(more)
                            raw = more
                        continue
                    ln = raw.decode("utf-8", errors="replace")
                    if not has_header and read_bytes <= head_scan_limit:
                        s = ln.strip()
                        if s.startswith("{"):
                            try:
                                obj = json.loads(s)
                            except (ValueError, TypeError):
                                obj = None
                            if isinstance(obj, dict) and _detect_header_family(obj, allowed_family=bound_family) == bound_family:
                                has_header = True
                    lines.append(ln)
                if not has_header:
                    return False, ""
                return True, _extract_searchable_from_lines(lines, provider=provider, max_chars=max_chars)

            header_line = ""
            scanned = 0
            while scanned < head_scan_limit:
                raw_line = fh.readline(head_scan_limit - scanned)
                if not raw_line:
                    break
                scanned += len(raw_line)
                if not raw_line.endswith(b"\n") and scanned >= head_scan_limit:
                    break
                s = raw_line.decode("utf-8", errors="replace").strip()
                if not s.startswith("{"):
                    continue
                try:
                    obj = json.loads(s)
                except (ValueError, TypeError):
                    continue
                if isinstance(obj, dict) and _detect_header_family(obj, allowed_family=bound_family) == bound_family:
                    header_line = s
                    break
            if not header_line:
                return False, ""
            raw_tail = _read_tail_complete_lines(fh, size, max_bytes)
            tail_lines = [
                raw_ln.decode("utf-8", errors="replace")
                for raw_ln in raw_tail.split(b"\n")
                if raw_ln and len(raw_ln) <= max_line_bytes
            ]
            return True, _extract_searchable_from_lines(
                [header_line, *tail_lines],
                provider=provider,
                max_chars=max_chars,
            )
    except OSError:
        return False, ""


def audit_verifier_manifest(
    verifier_result: dict[str, Any] | None,
    *,
    verifier_log_path: str | Path | None = None,
    repo_root: str | Path | None = None,
    audit_root: str | Path | None = None,
    expected_request_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Verify Stage 2 Verifier manifest claims against real log and artifact files."""
    if verifier_result is None:
        return {"ok": True, "issues": [], "verified_entries": 0}
    if not isinstance(verifier_result, dict) or not verifier_result:
        return {"ok": False, "issues": ["Verifier result is empty"], "verified_entries": 0}

    issues: list[str] = []
    verified = 0
    verified_expected = 0
    eff_expected: list[str] = (
        [str(x).strip() for x in expected_request_ids if str(x).strip()]
        if expected_request_ids is not None
        else [str(x).strip() for x in (verifier_result.get("expected_request_ids") or []) if str(x).strip()]
    )
    expected_set = set(eff_expected)
    err_str = str(verifier_result.get("error") or "").strip()
    if verifier_result.get("verification_incomplete"):
        issues.append(err_str or "Verifier marked verification_incomplete")
    elif err_str:
        issues.append(err_str)

    raw_missing = verifier_result.get("missing_request_ids")
    if raw_missing is not None and not isinstance(raw_missing, (list, tuple)):
        issues.append("Verifier missing_request_ids has invalid type")
        missing_ids: list[Any] = []
    else:
        missing_ids = list(raw_missing or [])
    if missing_ids:
        issues.append(f"Verifier missing request_ids: {', '.join(str(x) for x in missing_ids)}")

    raw_wd = verifier_result.get("watchdog")
    if raw_wd is not None and not isinstance(raw_wd, dict):
        issues.append("Verifier watchdog metadata has invalid type")
        wd_dict: dict[str, Any] = {}
    else:
        wd_dict = raw_wd or {}

    stall_status = str(verifier_result.get("stall_status") or "").strip().lower()
    wd_status = str(wd_dict.get("status") or "").strip().lower()
    allowed_wd_statuses = {"", "completed", "ok"}
    if stall_status not in allowed_wd_statuses or wd_status not in allowed_wd_statuses:
        reason = str(
            verifier_result.get("stall_reason")
            or wd_dict.get("stall_reason")
            or stall_status
            or wd_status
        ).strip()
        issues.append(f"Verifier execution failed ({stall_status or wd_status}): {reason}")

    root = Path(repo_root).expanduser().resolve() if repo_root else None
    eff_audit_root = (
        Path(audit_root).expanduser().resolve() if audit_root else _default_audit_root()
    )

    raw_log_path = verifier_result.get("log_path")
    if raw_log_path is not None and not isinstance(raw_log_path, str):
        issues.append("Verifier log_path has invalid type")
    if verifier_log_path is not None:
        lp: Path | None = Path(verifier_log_path)
        if isinstance(raw_log_path, str) and raw_log_path.strip():
            try:
                if Path(raw_log_path).expanduser().resolve() != Path(verifier_log_path).expanduser().resolve():
                    issues.append("Verifier result log_path does not match audited verifier_log_path")
            except OSError:
                issues.append("Verifier result log_path cannot be resolved against verifier_log_path")
    elif isinstance(raw_log_path, str) and raw_log_path:
        lp = Path(raw_log_path)
    else:
        lp = None

    provider = str(verifier_result.get("provider") or "")
    tool_records_norm: list[str] = []
    has_valid_header = False
    eff_reject_root = (
        None
        if (root is not None and eff_audit_root != root and eff_audit_root.is_relative_to(root))
        else root
    )
    if lp is not None:
        if not _is_confined_path(lp, [eff_audit_root], reject_root=eff_reject_root, reject_symlinks=True):
            issues.append("Verifier log_path outside trusted audit root")
        elif lp.is_file():
            has_valid_header, extracted = _inspect_private_log(lp, provider=provider)
            if extracted:
                tool_records_norm = [
                    _normalize_ws(seg)
                    for seg in extracted.split("\n\x00RECORD_BOUNDARY\x00\n")
                    if _normalize_ws(seg)
                ]
            try:
                from .client import _detect_agy_envelope_truncation

                raw_log_txt = lp.read_text(encoding="utf-8", errors="replace")
                trunc_hit = _detect_agy_envelope_truncation(raw_log_txt, "", stream_json=True)
                if trunc_hit:
                    issues.append("Verifier log contains binary <truncated N bytes> marker")
            except OSError as exc:
                logger.debug("verifier log truncation scan skipped (%s): %s", lp, exc)

    raw_manifest = verifier_result.get("manifest")
    if raw_manifest is not None and not isinstance(raw_manifest, list):
        issues.append("Verifier manifest has invalid type")
        manifest: list[Any] = []
    else:
        manifest = list(raw_manifest or [])

    raw_receipts = verifier_result.get("receipts")
    if raw_receipts is not None and not isinstance(raw_receipts, list):
        issues.append("Verifier receipts has invalid type")
        receipts_list: list[Any] = []
    else:
        receipts_list = list(raw_receipts or [])

    strategy = str(verifier_result.get("strategy") or "").strip().lower()
    allowed_artifact_roots = [r for r in (root, eff_audit_root) if r is not None]
    seen_manifest_ids: set[str] = set()

    raw_brief = verifier_result.get("brief")
    is_intentional_noop = (
        strategy in {"", "none"}
        and not eff_expected
        and not manifest
        and not receipts_list
        and not (verifier_result.get("attributed") or [])
        and not (raw_brief or [])
        and verifier_result.get("ran") is False
        and not err_str
        and not verifier_result.get("verification_incomplete")
        and not missing_ids
        and stall_status in allowed_wd_statuses
        and wd_status in allowed_wd_statuses
    )

    if not manifest:
        if eff_expected and strategy not in {"local_readonly", "search", "agent"}:
            issues.append(
                f"Verifier manifest omitted expected request_ids: {', '.join(eff_expected)}"
            )
        elif is_intentional_noop:
            pass
        elif strategy in {"local_readonly", "search", "agent"}:
            seen_fb_ids: set[str] = set()
            dup_fb_ids: list[str] = []
            valid_fallback_receipts: list[dict[str, Any]] = []
            for r in receipts_list:
                if not isinstance(r, dict):
                    continue
                fb_id = str(r.get("criterion_id") or "").strip()
                fb_cmd = str(r.get("command") or "").strip()
                fb_st = str(r.get("status") or "").lower()
                if not fb_id:
                    continue
                if fb_id in seen_fb_ids and fb_id not in dup_fb_ids:
                    dup_fb_ids.append(fb_id)
                seen_fb_ids.add(fb_id)
                if (
                    fb_cmd
                    and fb_st in {"pass", "fail"}
                    and (
                        (fb_st == "pass" and type(r.get("exit_code")) is int and r.get("exit_code") == 0)
                        or (
                            fb_st == "fail"
                            and bool(str(r.get("stdout_tail") or "").strip() or str(r.get("stderr_tail") or "").strip())
                        )
                    )
                ):
                    valid_fallback_receipts.append(r)
            if dup_fb_ids:
                issues.append(f"Verifier {strategy} receipts duplicate criterion_id: {', '.join(dup_fb_ids)}")
            if eff_expected:
                valid_fb_ids = {str(r.get("criterion_id") or "").strip() for r in valid_fallback_receipts}
                uncov_fb = [eid for eid in eff_expected if eid not in valid_fb_ids]
                if uncov_fb:
                    issues.append(f"Verifier manifest omitted expected request_ids: {', '.join(uncov_fb)}")
            if verifier_result.get("ran") is not True or not valid_fallback_receipts:
                issues.append(f"Verifier {strategy} fallback produced no verified receipts (ran={verifier_result.get('ran')!r})")
        else:
            issues.append("Verifier manifest is empty")

    verified_manifest_excerpts: dict[str, str] = {}
    for item in manifest:
        if not isinstance(item, dict):
            issues.append("Verifier manifest contains non-dict entry")
            continue
        rid = str(item.get("request_id") or item.get("id") or "?").strip()
        if rid and rid != "?":
            if rid in seen_manifest_ids:
                issues.append(f"Verifier manifest duplicate request_id: {rid}")
                continue
            seen_manifest_ids.add(rid)
        st = str(item.get("status") or "").strip().upper()
        raw_aps = item.get("artifact_paths")
        if raw_aps is not None and not isinstance(raw_aps, (list, tuple)):
            issues.append(f"Verifier {rid}: artifact_paths has invalid type")
            aps_iter: list[Any] = []
        else:
            aps_iter = list(raw_aps or [])
        for ap in aps_iter:
            if not isinstance(ap, str):
                issues.append(f"Verifier {rid}: artifact_path entry has invalid type")
                continue
            ap_str = ap.strip()
            if not ap_str:
                continue
            cand = Path(ap_str)
            if not cand.is_absolute() and root is not None:
                cand = root / cand
            if not _is_confined_path(cand, allowed_artifact_roots, reject_symlinks=True):
                issues.append(f"Verifier {rid}: artifact_path outside allowed roots: {ap_str}")
            elif not cand.exists():
                issues.append(f"Verifier {rid}: missing artifact_path {ap_str}")
        if st in ("CONFIRMED_PASS", "CONFIRMED_DEFECT"):
            norm_excerpt = _normalize_ws(str(item.get("observed_excerpt") or ""))
            if not norm_excerpt:
                issues.append(f"Verifier {rid}: missing observed_excerpt")
            elif len("".join(norm_excerpt.split())) < 8:
                issues.append(f"Verifier {rid}: observed_excerpt too short")
            elif not tool_records_norm:
                issues.append(f"Verifier {rid}: verifier log missing or contains no tool-output evidence")
            elif not any(norm_excerpt in rec_s for rec_s in tool_records_norm):
                issues.append(f"Verifier {rid}: observed_excerpt not found as contiguous ordered match in a single verifier tool record")
            else:
                verified += 1
                if rid and rid != "?":
                    verified_manifest_excerpts[rid] = norm_excerpt
                if not expected_set or rid in expected_set:
                    verified_expected += 1
        elif st == "UNVERIFIABLE_WITH_REASON":
            reason_txt = str(
                item.get("observed_excerpt") or item.get("reason") or item.get("detail") or ""
            ).strip()
            if not reason_txt:
                issues.append(f"Verifier {rid}: UNVERIFIABLE_WITH_REASON missing reason/excerpt")
            elif not has_valid_header or not tool_records_norm:
                issues.append(f"Verifier {rid}: UNVERIFIABLE_WITH_REASON lacks verified log tool-output evidence")
        else:
            issues.append(f"Verifier {rid}: unrecognized status {st!r}")

    if manifest and receipts_list:
        seen_rec_ids: set[str] = set()
        for rc_item in receipts_list:
            if not isinstance(rc_item, dict):
                issues.append("Verifier receipts contains non-dict entry")
                continue
            rc_id = str(rc_item.get("criterion_id") or rc_item.get("id") or "").strip()
            if not rc_id or rc_id not in seen_manifest_ids:
                issues.append(f"Verifier receipt {rc_id or '?'} does not match any manifest request_id")
                continue
            if rc_id in seen_rec_ids:
                issues.append(f"Verifier receipts duplicate criterion_id: {rc_id}")
                continue
            seen_rec_ids.add(rc_id)
            rc_tail = _normalize_ws(str(rc_item.get("stdout_tail") or rc_item.get("stderr_tail") or ""))
            if rc_id in verified_manifest_excerpts and rc_tail != verified_manifest_excerpts[rc_id]:
                issues.append(f"Verifier receipt {rc_id} tail does not match verified manifest observed_excerpt")

    if manifest and not issues:
        if eff_expected and verified_expected == 0:
            issues.append("Verifier manifest has zero verified entries covering expected request_ids")
        elif verified == 0:
            issues.append("Verifier manifest has zero verified entries")

    if eff_expected and manifest:
        uncovered = [eid for eid in eff_expected if eid not in seen_manifest_ids]
        if uncovered:
            issues.append(f"Verifier manifest omitted expected request_ids: {', '.join(uncovered)}")

    return {"ok": len(issues) == 0, "issues": issues, "verified_entries": verified}


def audit_critics_and_verifier(
    *,
    deliberations: list[dict[str, Any]],
    repo_root: str | Path,
    stage0_report: dict[str, Any] | None = None,
    verifier_result: dict[str, Any] | None = None,
    verifier_log_path: str | Path | None = None,
    audit_root: str | Path | None = None,
) -> dict[str, Any]:
    """Run deterministic 0-token forensics over all critics and Stage 2 Verifier."""
    repo = Path(repo_root).expanduser().resolve()
    s0 = stage0_report or {}
    valid_receipt_ids = {str(r) for r in (s0.get("valid_receipt_ids") or []) if str(r).strip()}
    receipt_corpus_by_id: dict[str, tuple[str, ...]] = {}
    for _rec in (s0.get("receipts") or []):
        if isinstance(_rec, dict):
            _rid = str(_rec.get("criterion_id") or _rec.get("id") or "").strip()
            if _rid and _rid not in receipt_corpus_by_id:
                receipt_corpus_by_id[_rid] = tuple(
                    s for s in (
                        _normalize_ws(str(_rec.get("stdout_tail") or "")),
                        _normalize_ws(str(_rec.get("stderr_tail") or "")),
                    )
                    if s
                )
    diff_files = {str(f) for f in (s0.get("diff_files") or []) if str(f).strip()}
    expected_passed, expected_skipped = _extract_stage0_counts(s0)
    if (
        isinstance(verifier_result, dict)
        and verifier_result.get("ran")
        and verifier_log_path is not None
        and isinstance(verifier_result.get("manifest"), list)
        and verifier_result.get("manifest")
    ):
        v_pre_audit = audit_verifier_manifest(
            verifier_result,
            verifier_log_path=verifier_log_path,
            repo_root=repo,
            audit_root=audit_root,
        )
        if v_pre_audit.get("ok"):
            ambiguous_v_ids: set[str] = set()
            for m_item in verifier_result.get("manifest") or []:
                if isinstance(m_item, dict) and m_item.get("status") in ("CONFIRMED_PASS", "CONFIRMED_DEFECT"):
                    exc_s = str(m_item.get("observed_excerpt") or "")
                    _mrid = str(m_item.get("request_id") or m_item.get("id") or "").strip()
                    if _mrid:
                        if _mrid in receipt_corpus_by_id or _mrid in ambiguous_v_ids:
                            ambiguous_v_ids.add(_mrid)
                            receipt_corpus_by_id.pop(_mrid, None)
                        else:
                            norm_exc = _normalize_ws(exc_s)
                            if norm_exc:
                                receipt_corpus_by_id[_mrid] = (norm_exc,)
                    for pm in _TEST_COUNT_RE.finditer(exc_s):
                        expected_passed.add(int(pm.group(1)))
                    for sm in _SKIP_COUNT_RE.finditer(exc_s):
                        expected_skipped.add(int(sm.group(1)))
    audits: list[dict[str, Any]] = []

    for d in deliberations:
        if not isinstance(d, dict):
            continue
        persona = str(d.get("persona") or d.get("role") or "critic")
        flaws: list[str] = []
        status = "CLEAN"
        reliability = "high"
        session_ok = True

        if d.get("error"):
            err = str(d.get("error"))
            if "timed out" in err.lower() or "timeout" in err.lower():
                status = "TIMED_OUT"
            else:
                status = "TOOL_ERROR"
            reliability = "low"
            session_ok = False
            flaws.append(f"critic execution error: {err[:160]}")

        elif not d.get("parse_ok", True):
            status = "TOOL_ERROR"
            reliability = "low"
            session_ok = False
            flaws.append("critic returned schema-invalid or unparseable JSON")

        if d.get("prompt_truncated"):
            status = "TOOL_ERROR"
            reliability = "low"
            session_ok = False
            flaws.append("binary_prompt_truncation_detected: agy <truncated N bytes> marker triggered")

        raw_tc = d.get("tool_calls")
        tc_verified = d.get("tool_calls_verified")
        if raw_tc is not None and int(raw_tc or 0) > 0:
            status = "TOOL_ERROR"
            reliability = "low"
            session_ok = False
            flaws.append(f"stateless_tool_call_violation: critic executed {int(raw_tc)} tool call(s)")
        elif tc_verified is False or ("tool_calls" in d and raw_tc is None):
            status = "TOOL_ERROR"
            reliability = "low"
            session_ok = False
            flaws.append(
                f"stateless_tool_call_unverified: tool_calls={raw_tc!r}, "
                f"tool_calls_verified={tc_verified!r}"
            )

        # Validate grounded_citations against files on disk
        raw_cits = [str(c) for c in (d.get("grounded_citations") or []) if str(c).strip()]
        if raw_cits:
            _valid, fab = validate_grounded_citations(
                raw_cits,
                valid_receipt_ids=valid_receipt_ids,
                diff_files=diff_files,
                repo_root=str(repo),
            )
            if fab:
                status = "FABRICATED_CITATION"
                reliability = "low"
                session_ok = False
                flaws.append(f"invalid/out-of-bounds grounded_citations: {', '.join(fab[:4])}")
        if d.get("fabricated_citations"):
            status = "FABRICATED_CITATION"
            reliability = "low"
            session_ok = False
            flaws.append(f"pre-detected fabricated_citations: {', '.join(str(x) for x in d['fabricated_citations'][:4])}")

        # Validate structured findings' file/line/evidence_quote against disk
        for f in d.get("findings") or []:
            if not isinstance(f, dict):
                continue
            fpath = str(f.get("file") or "").strip()
            fline = f.get("line", "")
            fquote = str(f.get("evidence_quote") or "").strip()
            fsev = str(f.get("severity") or "warning").strip().lower()
            if fpath:
                q_stat, q_detail = _check_quote_against_file(repo, fpath, fline, fquote)
                if q_stat == "fabricated":
                    if fsev == "blocker" or status == "CLEAN":
                        status = "FABRICATED_CITATION"
                        reliability = "low"
                        session_ok = False
                    flaws.append(f"{f.get('id', '?')}: {q_detail}")
                elif q_stat == "minor_slip":
                    if status == "CLEAN":
                        status = "MINOR_CITATION_SLIP"
                        reliability = "medium"
                    flaws.append(f"{f.get('id', '?')}: {q_detail}")
            elif fquote:
                norm_fq = _normalize_ws(fquote)
                raw_rids_field = f.get("receipt_ids")
                raw_ev_field = f.get("evidence")
                malformed_scalar_ref = (
                    (raw_rids_field is not None and not isinstance(raw_rids_field, (list, tuple)))
                    or (raw_ev_field is not None and not isinstance(raw_ev_field, (list, tuple)))
                )
                explicit_rid_list = [
                    *(raw_rids_field if isinstance(raw_rids_field, (list, tuple)) else []),
                    f.get("receipt_id") or "",
                ]
                ev_list = list(raw_ev_field) if isinstance(raw_ev_field, (list, tuple)) else []
                local_refs = [*explicit_rid_list, *ev_list]
                has_explicit_rids = any(str(x).strip() for x in explicit_rid_list)
                has_local_refs = any(str(x).strip() for x in local_refs)
                ref_source = explicit_rid_list if has_explicit_rids else (local_refs if has_local_refs else raw_cits)
                cited_rids: list[str] = []
                missing_local_rid = malformed_scalar_ref
                for cand_r in ref_source:
                    if not isinstance(cand_r, str):
                        if cand_r:
                            missing_local_rid = True
                        continue
                    cs = cand_r.strip()
                    if not cs:
                        continue
                    base_cs = cs.split(":", 1)[0].strip()
                    resolved_key = next((k for k in (cs, base_cs) if k in receipt_corpus_by_id), None)
                    if resolved_key is not None:
                        if resolved_key not in cited_rids:
                            cited_rids.append(resolved_key)
                    elif has_explicit_rids or has_local_refs:
                        missing_local_rid = True
                if not cited_rids or missing_local_rid:
                    matched_receipt = False
                elif has_local_refs:
                    matched_receipt = all(
                        any(norm_fq in seg for seg in receipt_corpus_by_id[rk]) for rk in cited_rids
                    )
                else:
                    matched_receipt = any(
                        any(norm_fq in seg for seg in receipt_corpus_by_id[rk]) for rk in cited_rids
                    )
                if not matched_receipt:
                    if fsev == "blocker" or status == "CLEAN":
                        status = "FABRICATED_CITATION"
                        reliability = "low"
                        session_ok = False
                    flaws.append(f"{f.get('id', '?')}: receipt evidence_quote not found verbatim in cited receipt output")

        # Cross-check cited pytest counts against Stage 0 receipts
        if expected_passed:
            raw_blob = "\n".join([
                str(d.get("claim") or ""),
                *(str(x) for x in (d.get("evidence") or [])),
            ])
            # Strip backticked or quoted inline code/output examples if the critic also cites the true Stage 0 count
            all_cited_counts = {int(m.group(1)) for m in _TEST_COUNT_RE.finditer(raw_blob)}
            text_blob = (
                re.sub(r"`[^`]*`|'[^']*'|\"[^\"]*\"", " ", raw_blob)
                if (all_cited_counts & set(expected_passed))
                else raw_blob
            )
            for m in _TEST_COUNT_RE.finditer(text_blob):
                cnt = int(m.group(1))
                if cnt not in expected_passed:
                    status = "FABRICATED_CITATION"
                    reliability = "low"
                    session_ok = False
                    flaws.append(
                        f"cited {cnt} passed tests, contradicting Stage 0 receipts {sorted(expected_passed)}"
                    )
            if expected_skipped:
                for m in _SKIP_COUNT_RE.finditer(text_blob):
                    scnt = int(m.group(1))
                    if scnt not in expected_skipped:
                        status = "FABRICATED_CITATION"
                        reliability = "low"
                        session_ok = False
                        flaws.append(
                            f"cited {scnt} skipped tests, contradicting Stage 0 receipts {sorted(expected_skipped)}"
                        )

        audits.append({
            "persona": persona,
            "reliability": reliability,
            "status": status,
            "session_ok": session_ok,
            "flaws": flaws,
        })

    expected_request_ids = _extract_expected_request_ids(deliberations)
    verifier_audit = audit_verifier_manifest(
        verifier_result,
        verifier_log_path=verifier_log_path,
        repo_root=repo,
        audit_root=audit_root,
        expected_request_ids=expected_request_ids,
    )
    return {
        "critic_session_audits": audits,
        "verifier_audit": verifier_audit,
        "all_clean": all(a["session_ok"] for a in audits) and verifier_audit["ok"],
    }
