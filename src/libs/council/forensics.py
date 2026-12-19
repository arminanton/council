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

import shlex

import json
import logging
import os
import re
import stat
from collections import deque
from dataclasses import dataclass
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


@dataclass(frozen=True)
class _ToolRecord:
    command: str | None
    requires_command: bool
    exit_code: int | None
    norm_text: str
    redacted_norm_text: str
    had_secret: bool


_FORENSIC_SECRET_RE = re.compile(
    r"(?:-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----|"
    r"\bsk-[A-Za-z0-9_-]{12,}|\bgh[pousr]_[A-Za-z0-9_]{16,}|\bAKIA[0-9A-Z]{16}\b|"
    r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}|"
    r"\b(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|API_KEY|SECRET|TOKEN|PASSWORD)\s*[:=]\s*\S+)",
    re.IGNORECASE,
)


def _commands_match_forensic(claimed: str, recorded: str) -> bool:
    c_norm = _normalize_ws(claimed)
    r_norm = _normalize_ws(recorded)
    if not c_norm or not r_norm:
        return False
    if c_norm == r_norm:
        return True
    try:
        r_parts = shlex.split(recorded)
    except ValueError:
        r_parts = []
    if (
        len(r_parts) == 3
        and r_parts[0] in ("/bin/bash", "bash", "/bin/sh", "sh")
        and r_parts[1] in ("-lc", "-c")
    ):
        script_body = r_parts[2].strip()
        if _normalize_ws(script_body) == c_norm:
            return True
    return False


_AUTHENTIC_RUNNER_PASS_LINE_RE = re.compile(
    r"^\s*(?:=+\s*(?:[A-Za-z0-9_.,:\s-]+,\s*)?(\d+)\s+passed\b[^=\n\[\]]*?\bin\s+\d+(?:\.\d+)?s(?:\s*\([0-9:]+\))?\s*=+"
    r"|(\d+)\s+passed(?:,\s*\d+\s+(?:failed|errors?|skipped|deselected|xfailed|xpassed|warnings?|rerun))*\s+in\s+\d+(?:\.\d+)?s(?:\s*\([0-9:]+\))?"
    r"|test result:\s+(?:ok|FAILED)\.\s+(\d+)\s+passed;\s+\d+\s+failed;)\s*$",
    re.IGNORECASE,
)
_CRITIC_PASS_COUNT_RE = re.compile(r"\b(\d+)\s+passed\b", re.IGNORECASE)
_CRITIC_TRANSITIVE_PASS_RE = re.compile(
    r"\bstage\s*[-_]?\s*[02]\s+passed\s+(\d+)\s+tests?\b",
    re.IGNORECASE,
)
_NON_EXEC_PYTEST_FLAGS = frozenset({"--collect-only", "--co", "--help", "-h", "--version", "-V", "--fixtures", "--markers"})


def _extract_authentic_runner_passed_counts(text: str) -> set[int]:
    out: set[int] = set()
    for raw_ln in (text or "").splitlines():
        if "::" in raw_ln or "[" in raw_ln or "]" in raw_ln:
            continue
        m = _AUTHENTIC_RUNNER_PASS_LINE_RE.match(raw_ln)
        if m:
            raw_g = m.group(1) or m.group(2) or m.group(3)
            if raw_g is not None:
                out.add(int(raw_g))
    return out


def _extract_critic_clause_pass_counts(text: str) -> list[int]:
    counts = [int(m.group(1)) for m in _CRITIC_TRANSITIVE_PASS_RE.finditer(text or "")]
    scrubbed = _CRITIC_TRANSITIVE_PASS_RE.sub(" ", text or "")
    counts.extend(int(m.group(1)) for m in _CRITIC_PASS_COUNT_RE.finditer(scrubbed))
    return counts


def _is_real_test_runner_command(cmd_str: str) -> bool:
    if not cmd_str or not cmd_str.strip():
        return False
    if "`" in cmd_str or "$(" in cmd_str:
        return False
    import shlex as _shlex

    try:
        lexer = _shlex.shlex(cmd_str, posix=True, punctuation_chars=";&|")
        lexer.whitespace_split = True
        all_toks = list(lexer)
    except ValueError:
        return False
    clauses: list[list[str]] = []
    cur_c: list[str] = []
    for tk in all_toks:
        if tk in ("||", "|", "&"):
            return False
        if tk in ("&&", ";"):
            if cur_c:
                clauses.append(cur_c)
                cur_c = []
            continue
        cur_c.append(tk)
    if cur_c:
        clauses.append(cur_c)

    saw_runner = False
    for toks in clauses:
        idx = 0
        while idx < len(toks):
            tk = toks[idx]
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tk):
                idx += 1
                continue
            b_tk = os.path.basename(tk).lower()
            if b_tk in ("env", "nice", "nohup"):
                idx += 1
                continue
            if b_tk == "timeout":
                idx += 1
                while idx < len(toks) and toks[idx].startswith("-"):
                    idx += 2 if toks[idx] in ("-k", "-s") else 1
                if idx < len(toks):
                    idx += 1
                continue
            break
        if idx >= len(toks):
            continue
        exe = os.path.basename(toks[idx]).lower()
        rest = [t.lower() for t in toks[idx + 1 :]]
        if exe in ("cd", "export", "umask", "set"):
            continue
        if any(r in _NON_EXEC_PYTEST_FLAGS or r.startswith("--collect-only=") for r in rest):
            return False
        clause_is_runner = False
        if exe in ("pytest", "py.test", "vitest", "jest"):
            clause_is_runner = True
        elif exe in ("python", "python3") or re.fullmatch(r"python3\.\d+", exe):
            for r_i, rt in enumerate(rest):
                if rt == "-c":
                    return False
                if rt == "-m" and r_i + 1 < len(rest) and rest[r_i + 1] in ("pytest", "unittest"):
                    clause_is_runner = True
                    break
                if not rt.startswith("-"):
                    break
        elif exe == "cargo" and rest and rest[0] in ("test", "nextest"):
            clause_is_runner = True
        elif exe == "go" and rest and rest[0] == "test":
            clause_is_runner = True
        elif exe in ("npm", "pnpm", "yarn", "bun") and rest and (
            rest[0] == "test" or (len(rest) >= 2 and rest[0] in ("run", "run-script") and rest[1] == "test")
        ):
            clause_is_runner = True
        if not clause_is_runner:
            return False
        saw_runner = True
    return saw_runner

def _record_matches_manifest_entry(
    rec: _ToolRecord,
    norm_excerpt: str,
    claimed_cmd: str,
) -> bool:
    text_ok = (norm_excerpt in rec.norm_text) or (
        rec.had_secret and norm_excerpt in rec.redacted_norm_text
    )
    if not text_ok:
        return False
    if claimed_cmd:
        if rec.command is None:
            return False
        return _commands_match_forensic(claimed_cmd, rec.command)
    return True


def _build_tool_record(
    extracted: list[str],
    *,
    command: str | None = None,
    requires_command: bool = False,
    exit_code: int | None = None,
) -> _ToolRecord | None:
    non_empty = [seg for seg in extracted if seg]
    if not non_empty:
        return None
    joined = "\n".join(non_empty)
    norm_j = _normalize_ws(joined)
    if not norm_j:
        return None
    had_sec = bool(_FORENSIC_SECRET_RE.search(joined))
    red_norm = _normalize_ws(_FORENSIC_SECRET_RE.sub("[REDACTED]", joined)) if had_sec else norm_j
    return _ToolRecord(
        command=(command.strip() if isinstance(command, str) and command.strip() else None),
        requires_command=requires_command,
        exit_code=(exit_code if type(exit_code) is int else None),
        norm_text=norm_j,
        redacted_norm_text=red_norm,
        had_secret=had_sec,
    )


def _extract_tool_records_from_lines(
    lines: Iterable[str],
    *,
    provider: str = "",
    max_chars: int = 32 * 1024 * 1024,
) -> tuple[bool, list[_ToolRecord]]:
    bound_family = _STRUCTURED_PROVIDER_MAP.get((provider or "").strip().lower())
    if not bound_family:
        return False, []

    seen_header = False
    records: deque[_ToolRecord] = deque()
    total_chars = 0
    claude_tool_cmds: dict[str, str] = {}

    def _push_rec(rec: _ToolRecord | None) -> None:
        nonlocal total_chars
        if rec is None or max_chars <= 0:
            return
        if len(rec.norm_text) > max_chars:
            clipped_norm = rec.norm_text[-max_chars:]
            clipped_red = rec.redacted_norm_text[-max_chars:]
            rec = _ToolRecord(
                command=rec.command,
                requires_command=rec.requires_command,
                exit_code=rec.exit_code,
                norm_text=clipped_norm,
                redacted_norm_text=clipped_red,
                had_secret=rec.had_secret,
            )
        records.append(rec)
        total_chars += len(rec.norm_text)
        while len(records) > 1 and total_chars > max_chars:
            popped = records.popleft()
            total_chars -= len(popped.norm_text)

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

        if bound_family == "agy":
            if str(o.get("event") or "") == "step_update":
                su = o.get("step_update")
                if isinstance(su, dict) and str(su.get("step_type") or "") == "tool":
                    st_val = str(su.get("state") or "").strip().upper()
                    if st_val in _AGY_COMPLETED_STATES or st_val in {"ERROR", "FAILED"}:
                        extracted: list[str] = []
                        ti = su.get("tool_info")
                        rec_cmd: str | None = None
                        rec_ec: int | None = None
                        if isinstance(ti, dict):
                            _collect_tool_output_fields(ti, extracted)
                            raw_c = ti.get("command")
                            if isinstance(raw_c, str) and raw_c.strip():
                                rec_cmd = raw_c.strip()
                            raw_ec = ti.get("exit_code")
                            if type(raw_ec) is int:
                                rec_ec = None if (st_val in {"ERROR", "FAILED"} and raw_ec == 0) else raw_ec
                        _collect_tool_output_fields(
                            {k: v for k, v in su.items() if k != "tool_info"},
                            extracted,
                        )
                        _push_rec(_build_tool_record(extracted, command=rec_cmd, requires_command=True, exit_code=rec_ec))
        elif bound_family == "codex":
            if str(o.get("type") or "") == "item.completed":
                item = o.get("item")
                if isinstance(item, dict):
                    itype = str(item.get("type") or "")
                    if itype in {"command_execution", "mcp_tool_call", "file_change"}:
                        extracted = []
                        _collect_tool_output_fields({k: v for k, v in item.items() if k != "result"}, extracted)
                        res_obj = item.get("result")
                        if isinstance(res_obj, dict):
                            _collect_tool_output_fields(res_obj, extracted)
                        elif isinstance(res_obj, (str, list)):
                            _collect_json_strings(res_obj, extracted)
                        raw_c = item.get("command") if itype == "command_execution" else (item.get("command") or item.get("name") or item.get("tool"))
                        rec_cmd = raw_c.strip() if isinstance(raw_c, str) and raw_c.strip() else None
                        raw_ec = item.get("exit_code")
                        ist_low = str(item.get("status") or "").strip().lower()
                        if type(raw_ec) is int:
                            rec_ec = None if (ist_low in {"failed", "error"} and raw_ec == 0) else raw_ec
                        else:
                            rec_ec = None
                        _push_rec(_build_tool_record(extracted, command=rec_cmd, requires_command=True, exit_code=rec_ec))
        elif bound_family == "claude":
            ev_t = str(o.get("type") or "")
            if ev_t == "assistant":
                amsg = o.get("message")
                if isinstance(amsg, dict) and isinstance(amsg.get("content"), list):
                    for ablk in amsg["content"]:
                        if isinstance(ablk, dict) and str(ablk.get("type") or "") == "tool_use":
                            tuid = str(ablk.get("id") or "").strip()
                            tinp = ablk.get("input")
                            tcmd = ""
                            if isinstance(tinp, dict) and isinstance(tinp.get("command"), str):
                                tcmd = tinp["command"].strip()
                            elif isinstance(ablk.get("name"), str):
                                tcmd = ablk["name"].strip()
                            if tuid and tcmd:
                                claude_tool_cmds[tuid] = tcmd
            elif ev_t == "user":
                msg = o.get("message")
                if isinstance(msg, dict) and isinstance(msg.get("content"), list):
                    for blk in msg["content"]:
                        if isinstance(blk, dict) and str(blk.get("type") or "") == "tool_result":
                            blk_ext: list[str] = []
                            _collect_tool_output_fields(blk, blk_ext)
                            tuid = str(blk.get("tool_use_id") or "").strip()
                            b_cmd = (
                                claude_tool_cmds.get(tuid)
                                if tuid
                                else (blk["command"].strip() if isinstance(blk.get("command"), str) and blk["command"].strip() else None)
                            )
                            raw_bec = blk.get("exit_code")
                            if type(raw_bec) is int:
                                b_ec = None if (bool(blk.get("is_error")) and raw_bec == 0) else raw_bec
                            else:
                                b_ec = None
                            _push_rec(
                                _build_tool_record(
                                    blk_ext,
                                    command=b_cmd,
                                    requires_command=True,
                                    exit_code=b_ec,
                                )
                            )

    return seen_header, list(records)


def _extract_searchable_from_lines(
    lines: Iterable[str],
    *,
    provider: str = "",
    max_chars: int = 32 * 1024 * 1024,
) -> str:
    _seen, recs = _extract_tool_records_from_lines(lines, provider=provider, max_chars=max_chars)
    return "\n".join(r.redacted_norm_text for r in recs)


def _inspect_open_log_handle(
    fh: Any,
    *,
    provider: str = "",
    max_bytes: int = 32 * 1024 * 1024,
    max_line_bytes: int = 8 * 1024 * 1024,
    max_chars: int = 32 * 1024 * 1024,
) -> tuple[bool, list[_ToolRecord], bool, str]:
    """Bounded inspection on an already-validated open file handle without reopening by pathname."""
    from .client import _detect_agy_envelope_truncation

    bound_family = _STRUCTURED_PROVIDER_MAP.get((provider or "").strip().lower())
    head_scan_limit = min(max(max_bytes, 1024 * 1024), 4 * 1024 * 1024)
    try:
        fh.seek(0)
        st0 = os.fstat(fh.fileno())
        size = st0.st_size
        if size <= max_bytes:
            lines: list[str] = []
            read_bytes = 0
            has_header = False
            trunc_hit = False
            oversize_line = False
            while read_bytes < size + 1:
                raw = fh.readline(max_line_bytes + 1)
                if not raw:
                    break
                read_bytes += len(raw)
                if len(raw) > max_line_bytes:
                    oversize_line = True
                    chunk_s = raw.decode("utf-8", errors="replace")
                    if _BINARY_TRUNC_RE.search(chunk_s):
                        trunc_hit = True
                    while not raw.endswith(b"\n"):
                        more = fh.readline(max_line_bytes + 1)
                        if not more:
                            break
                        read_bytes += len(more)
                        if _BINARY_TRUNC_RE.search(more.decode("utf-8", errors="replace")):
                            trunc_hit = True
                        raw = more
                    continue
                ln = raw.decode("utf-8", errors="replace")
                if bound_family and not has_header and read_bytes <= head_scan_limit:
                    s = ln.strip()
                    if s.startswith("{"):
                        try:
                            obj = json.loads(s)
                        except (ValueError, TypeError):
                            obj = None
                        if isinstance(obj, dict) and _detect_header_family(obj, allowed_family=bound_family) == bound_family:
                            has_header = True
                lines.append(ln)
            if not trunc_hit and lines:
                trunc_hit = _detect_agy_envelope_truncation("".join(lines), "", stream_json=True)
            if not has_header:
                return False, [], trunc_hit, ("oversize verifier log line" if oversize_line else "")
            _sh, recs = _extract_tool_records_from_lines(lines, provider=provider, max_chars=max_chars)
            return True, recs, trunc_hit, ""
        header_line = ""
        scanned = 0
        trunc_hit = False
        while scanned < head_scan_limit:
            raw_line = fh.readline(min(max_line_bytes + 1, head_scan_limit - scanned))
            if not raw_line:
                break
            scanned += len(raw_line)
            s_dec = raw_line.decode("utf-8", errors="replace")
            if _detect_agy_envelope_truncation(s_dec, "", stream_json=True):
                trunc_hit = True
            if not raw_line.endswith(b"\n") and scanned >= head_scan_limit:
                break
            s = s_dec.strip()
            if not s.startswith("{"):
                continue
            try:
                obj = json.loads(s)
            except (ValueError, TypeError):
                continue
            if bound_family and isinstance(obj, dict) and _detect_header_family(obj, allowed_family=bound_family) == bound_family:
                header_line = s
                break
        tail_start = max(scanned, size - max_bytes)
        if not trunc_hit and tail_start > scanned:
            fh.seek(scanned)
            rem_mid = tail_start - scanned
            carry = b""
            while rem_mid > 0:
                chk_m = fh.read(min(262144, rem_mid))
                if not chk_m:
                    break
                rem_mid -= len(chk_m)
                probe_b = carry + chk_m
                if _BINARY_TRUNC_RE.search(probe_b.decode("utf-8", errors="replace")):
                    for pln in probe_b.splitlines():
                        if _detect_agy_envelope_truncation(pln.decode("utf-8", errors="replace"), "", stream_json=True):
                            trunc_hit = True
                            break
                    if trunc_hit:
                        break
                carry = chk_m[-64:]
        if not header_line:
            raw_tail0 = _read_tail_complete_lines(fh, size, max_bytes)
            for raw_ln0 in raw_tail0.splitlines():
                if raw_ln0 and _detect_agy_envelope_truncation(raw_ln0.decode("utf-8", errors="replace"), "", stream_json=True):
                    trunc_hit = True
            return False, [], trunc_hit, ""
        raw_tail = _read_tail_complete_lines(fh, size, max_bytes)
        tail_lines: list[str] = []
        for raw_ln in raw_tail.split(b"\n"):
            if not raw_ln:
                continue
            dec_ln = raw_ln.decode("utf-8", errors="replace")
            if _detect_agy_envelope_truncation(dec_ln, "", stream_json=True):
                trunc_hit = True
            if len(raw_ln) <= max_line_bytes:
                tail_lines.append(dec_ln)
        _sh, recs = _extract_tool_records_from_lines(
            [header_line, *tail_lines],
            provider=provider,
            max_chars=max_chars,
        )
        return True, recs, trunc_hit, ""
    except OSError as exc:
        return False, [], False, f"Verifier log scan I/O error: {type(exc).__name__}"


def _inspect_private_log_records(
    path: Path,
    *,
    provider: str = "",
    max_bytes: int = 32 * 1024 * 1024,
    max_line_bytes: int = 8 * 1024 * 1024,
    max_chars: int = 32 * 1024 * 1024,
) -> tuple[bool, list[_ToolRecord], bool, str]:
    """Single-descriptor bounded inspection returning (has_header, records, trunc_hit, scan_error)."""
    try:
        fh = _open_private_log(path)
        if fh is None:
            return False, [], False, "unable to open private verifier log"
        with fh:
            return _inspect_open_log_handle(
                fh,
                provider=provider,
                max_bytes=max_bytes,
                max_line_bytes=max_line_bytes,
                max_chars=max_chars,
            )
    except OSError as exc:
        return False, [], False, f"Verifier log scan I/O error: {type(exc).__name__}"


def _extract_searchable_from_file(
    path: Path,
    *,
    provider: str = "",
    max_bytes: int = 32 * 1024 * 1024,
    max_line_bytes: int = 8 * 1024 * 1024,
    max_chars: int = 32 * 1024 * 1024,
) -> str:
    ok_h, recs, _tr, _err = _inspect_private_log_records(
        path,
        provider=provider,
        max_bytes=max_bytes,
        max_line_bytes=max_line_bytes,
        max_chars=max_chars,
    )
    return "\n".join(r.redacted_norm_text for r in recs) if ok_h else ""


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
    ok_h, recs, _tr, err = _inspect_private_log_records(
        path,
        provider=provider,
        max_bytes=max_bytes,
        max_line_bytes=max_line_bytes,
        max_chars=max_chars,
    )
    if not ok_h or err:
        return False, ""
    return True, "\n".join(r.redacted_norm_text for r in recs)


def audit_verifier_manifest(
    verifier_result: dict[str, Any] | None,
    *,
    verifier_log_path: str | Path | None = None,
    repo_root: str | Path | None = None,
    audit_root: str | Path | None = None,
    expected_request_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Verify Stage 2 Verifier manifest claims against real log and artifact files."""
    bad_expected_type = False
    if expected_request_ids is not None:
        if isinstance(expected_request_ids, (list, tuple, set)):
            eff_expected = [str(x).strip() for x in expected_request_ids if str(x).strip()]
        else:
            eff_expected = []
            bad_expected_type = True
    else:
        raw_emb_exp = verifier_result.get("expected_request_ids") if isinstance(verifier_result, dict) else None
        if raw_emb_exp is None:
            eff_expected = []
        elif isinstance(raw_emb_exp, (list, tuple, set)):
            eff_expected = [str(x).strip() for x in raw_emb_exp if str(x).strip()]
        else:
            eff_expected = []
            bad_expected_type = True
    if verifier_result is None:
        if eff_expected:
            return {
                "ok": False,
                "issues": [f"Verifier result missing for expected request_ids: {', '.join(eff_expected)}"],
                "verified_entries": 0,
            }
        return {"ok": True, "issues": [], "verified_entries": 0}
    if not isinstance(verifier_result, dict) or not verifier_result:
        return {"ok": False, "issues": ["Verifier result is empty"], "verified_entries": 0}

    issues: list[str] = []
    if bad_expected_type:
        issues.append("Verifier expected_request_ids has invalid non-sequence type")
    verified = 0
    verified_expected = 0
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
    tool_records: list[_ToolRecord] = []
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
            has_valid_header, tool_records, trunc_hit, scan_err = _inspect_private_log_records(
                lp, provider=provider
            )
            if scan_err:
                issues.append(scan_err)
            if trunc_hit:
                issues.append("Verifier log contains binary <truncated N bytes> marker")

    raw_manifest = verifier_result.get("manifest")
    if raw_manifest is not None and not isinstance(raw_manifest, list):
        issues.append("Verifier manifest has invalid type")
        manifest: list[Any] = []
    else:
        manifest = list(raw_manifest or [])

    has_receipts_key = "receipts" in verifier_result and verifier_result.get("receipts") is not None
    raw_receipts = verifier_result.get("receipts")
    if raw_receipts is not None and not isinstance(raw_receipts, list):
        issues.append("Verifier receipts has invalid type")
        receipts_list: list[Any] = []
    else:
        receipts_list = list(raw_receipts or [])

    strategy = str(verifier_result.get("strategy") or "").strip().lower()
    allowed_artifact_roots = [r for r in (root, eff_audit_root) if r is not None]
    seen_manifest_ids: set[str] = set()
    manifest_status_by_id: dict[str, str] = {}
    matched_record_by_id: dict[str, _ToolRecord] = {}

    raw_brief = verifier_result.get("brief")
    is_intentional_noop = (
        strategy in {"", "none", "skip", "skipped"}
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
        if is_intentional_noop:
            pass
        elif eff_expected and strategy not in {"local_readonly", "search", "agent"}:
            issues.append(
                f"Verifier manifest omitted expected request_ids: {', '.join(eff_expected)}"
            )
        elif (not is_intentional_noop) and strategy == "agent" and (lp is None or not has_valid_header or not tool_records):
            issues.append(
                "Verifier agent result lacks authenticated log evidence"
                + (f" for expected request_ids: {', '.join(eff_expected)}" if eff_expected else "")
            )
        elif strategy in {"local_readonly", "search", "agent"}:
            seen_fb_ids: set[str] = set()
            dup_fb_ids: list[str] = []
            valid_fallback_receipts: list[dict[str, Any]] = []
            for r in receipts_list:
                if not isinstance(r, dict):
                    issues.append(f"Verifier {strategy} receipts contains non-dict entry")
                    continue
                fb_id = str(r.get("criterion_id") or "").strip()
                fb_cmd = str(r.get("command") or "").strip()
                fb_st = str(r.get("status") or "").strip().lower()
                if not fb_id:
                    issues.append(f"Verifier {strategy} receipt missing criterion_id")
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
            if strategy == "agent":
                authed_fb: list[dict[str, Any]] = []
                for r in valid_fallback_receipts:
                    fb_c = str(r.get("command") or "").strip()
                    r_st = str(r.get("status") or "").strip().lower()
                    r_ec = r.get("exit_code")
                    has_r_ec = "exit_code" in r and r_ec is not None
                    out_t = _normalize_ws(str(r.get("stdout_tail") or ""))
                    err_t = _normalize_ws(str(r.get("stderr_tail") or ""))
                    if not fb_c or (has_r_ec and type(r_ec) is not int):
                        continue
                    matched_ag = False
                    for tr in tool_records:
                        if r_st == "pass" and not (type(tr.exit_code) is int and tr.exit_code == 0):
                            continue
                        if has_r_ec and not (type(tr.exit_code) is int and tr.exit_code == r_ec):
                            continue
                        if out_t or err_t:
                            if out_t and not _record_matches_manifest_entry(tr, out_t, fb_c):
                                continue
                            if err_t and not _record_matches_manifest_entry(tr, err_t, fb_c):
                                continue
                            matched_ag = True
                            break
                        if tr.command is not None and _commands_match_forensic(fb_c, tr.command):
                            matched_ag = True
                            break
                    if matched_ag:
                        authed_fb.append(r)
                valid_fallback_receipts = authed_fb
                if eff_expected:
                    authed_ids = {str(r.get("criterion_id") or "").strip() for r in valid_fallback_receipts}
                    uncov_ag = [eid for eid in eff_expected if eid not in authed_ids]
                    if uncov_ag:
                        issues.append(f"Verifier agent receipts lacked authenticated tool command match for: {', '.join(uncov_ag)}")
            if verifier_result.get("ran") is not True or not valid_fallback_receipts:
                issues.append(f"Verifier {strategy} fallback produced no verified receipts (ran={verifier_result.get('ran')!r})")
            elif not issues:
                verified = len(valid_fallback_receipts)
                if eff_expected:
                    verified_expected = sum(
                        1 for r in valid_fallback_receipts if str(r.get("criterion_id") or "").strip() in expected_set
                    )
        else:
            issues.append("Verifier manifest is empty")

    verified_manifest_excerpts: dict[str, str] = {}
    for item in manifest:
        if not isinstance(item, dict):
            issues.append("Verifier manifest contains non-dict entry")
            continue
        rid = str(item.get("request_id") or item.get("id") or "").strip()
        if not rid or rid == "?":
            issues.append("Verifier manifest entry missing valid request_id")
            rid = "?"
        else:
            if rid in seen_manifest_ids:
                issues.append(f"Verifier manifest duplicate request_id: {rid}")
                continue
            seen_manifest_ids.add(rid)
        st = str(item.get("status") or "").strip().upper()
        if rid != "?":
            manifest_status_by_id[rid] = st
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
            claimed_cmd = str(item.get("evidence_command") or item.get("command") or "").strip()
            if strategy == "deep_tmux" and not claimed_cmd:
                issues.append(f"Verifier {rid}: missing mandatory evidence_command")
            elif not norm_excerpt:
                issues.append(f"Verifier {rid}: missing observed_excerpt")
            elif len("".join(norm_excerpt.split())) < 8:
                issues.append(f"Verifier {rid}: observed_excerpt too short")
            elif not tool_records:
                issues.append(f"Verifier {rid}: verifier log missing or contains no tool-output evidence")
            else:
                matching_recs = [
                    rec for rec in tool_records if _record_matches_manifest_entry(rec, norm_excerpt, claimed_cmd)
                ]
                if st == "CONFIRMED_PASS":
                    matched_rec = next(
                        (rec for rec in matching_recs if type(rec.exit_code) is int and rec.exit_code == 0),
                        matching_recs[0] if matching_recs else None,
                    )
                elif st == "CONFIRMED_DEFECT":
                    matched_rec = next(
                        (rec for rec in matching_recs if type(rec.exit_code) is int and rec.exit_code != 0),
                        matching_recs[0] if matching_recs else None,
                    )
                else:
                    matched_rec = matching_recs[0] if matching_recs else None
                if matched_rec is None:
                    issues.append(
                        f"Verifier {rid}: observed_excerpt or evidence_command not matched in any single authenticated verifier tool record"
                    )
                elif st == "CONFIRMED_PASS" and not (type(matched_rec.exit_code) is int and matched_rec.exit_code == 0):
                    issues.append(
                        f"Verifier {rid}: CONFIRMED_PASS requires recorded exit_code 0 (got {matched_rec.exit_code!r})"
                    )
                elif st == "CONFIRMED_DEFECT" and type(matched_rec.exit_code) is not int:
                    issues.append(
                        f"Verifier {rid}: CONFIRMED_DEFECT requires recorded integer exit_code (got {matched_rec.exit_code!r})"
                    )
                elif rid != "?":
                    verified += 1
                    verified_manifest_excerpts[rid] = norm_excerpt
                    matched_record_by_id[rid] = matched_rec
                    if not expected_set or rid in expected_set:
                        verified_expected += 1
        elif st == "UNVERIFIABLE_WITH_REASON":
            reason_txt = str(
                item.get("observed_excerpt") or item.get("reason") or item.get("detail") or ""
            ).strip()
            if not reason_txt:
                issues.append(f"Verifier {rid}: UNVERIFIABLE_WITH_REASON missing reason/excerpt")
            elif not has_valid_header or not tool_records:
                issues.append(f"Verifier {rid}: UNVERIFIABLE_WITH_REASON lacks verified log tool-output evidence")
            elif expected_set and rid in expected_set:
                issues.append(f"Verifier {rid}: expected request_id remained UNVERIFIABLE_WITH_REASON")
        else:
            issues.append(f"Verifier {rid}: unrecognized status {st!r}")

    if manifest and not has_receipts_key:
        issues.append("Verifier receipts missing for non-empty manifest")
    elif manifest and (has_receipts_key or receipts_list):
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
            m_st = manifest_status_by_id.get(rc_id, "")
            expected_rc_st = (
                "pass"
                if m_st == "CONFIRMED_PASS"
                else ("fail" if m_st == "CONFIRMED_DEFECT" else "unverified")
            )
            if "status" not in rc_item:
                issues.append(f"Verifier receipt {rc_id} missing mandatory status field")
            else:
                rc_st = str(rc_item.get("status") or "").strip().lower()
                if rc_st != expected_rc_st:
                    issues.append(
                        f"Verifier receipt {rc_id} status {rc_st!r} contradicts manifest disposition {m_st!r}"
                    )
            if m_st == "CONFIRMED_PASS" and ("exit_code" not in rc_item or rc_item.get("exit_code") is None):
                issues.append(f"Verifier receipt {rc_id} missing concrete exit_code for CONFIRMED_PASS")
            if "exit_code" in rc_item and rc_item.get("exit_code") is not None:
                rc_ec = rc_item.get("exit_code")
                if type(rc_ec) is not int:
                    issues.append(f"Verifier receipt {rc_id} exit_code has invalid type")
                else:
                    if m_st == "CONFIRMED_PASS" and rc_ec != 0:
                        issues.append(f"Verifier receipt {rc_id} exit_code {rc_ec} contradicts CONFIRMED_PASS")
                    elif m_st == "UNVERIFIABLE_WITH_REASON":
                        issues.append(f"Verifier receipt {rc_id} claims concrete exit_code {rc_ec} for UNVERIFIABLE_WITH_REASON")
                    mrec = matched_record_by_id.get(rc_id)
                    if mrec is not None:
                        if mrec.exit_code is None:
                            issues.append(
                                f"Verifier receipt {rc_id} claims concrete exit_code {rc_ec} when recorded tool exit_code is missing"
                            )
                        elif rc_ec != mrec.exit_code:
                            issues.append(
                                f"Verifier receipt {rc_id} exit_code {rc_ec} does not match recorded tool exit_code {mrec.exit_code}"
                            )
            rc_cmd = str(rc_item.get("command") or "").strip()
            if rc_cmd and rc_id in matched_record_by_id:
                mrec_c = matched_record_by_id[rc_id]
                if mrec_c.command is None:
                    issues.append(
                        f"Verifier receipt {rc_id} claims command {rc_cmd!r} when recorded tool command is missing"
                    )
                elif not _commands_match_forensic(rc_cmd, mrec_c.command):
                    issues.append(
                        f"Verifier receipt {rc_id} command {rc_cmd!r} does not match recorded tool command {mrec_c.command!r}"
                    )
            out_tail = _normalize_ws(str(rc_item.get("stdout_tail") or ""))
            err_tail = _normalize_ws(str(rc_item.get("stderr_tail") or ""))
            if rc_id in verified_manifest_excerpts:
                exp_exc = verified_manifest_excerpts[rc_id]
                mrec = matched_record_by_id.get(rc_id)
                if not out_tail and not err_tail:
                    issues.append(f"Verifier receipt {rc_id} has empty stdout_tail and stderr_tail")
                for stream_name, s_val in (("stdout_tail", out_tail), ("stderr_tail", err_tail)):
                    if not s_val:
                        continue
                    in_mrec = mrec is not None and (
                        s_val in mrec.norm_text or (mrec.had_secret and s_val in mrec.redacted_norm_text)
                    )
                    if s_val != exp_exc and not in_mrec:
                        issues.append(
                            f"Verifier receipt {rc_id} {stream_name} does not match authenticated tool output"
                        )
        missing_manifest_recs = [mid for mid in seen_manifest_ids if mid not in seen_rec_ids]
        if missing_manifest_recs:
            issues.append(f"Verifier receipts omitted manifest request_ids: {', '.join(sorted(missing_manifest_recs))}")
        missing_rec_for_manifest = sorted(seen_manifest_ids - seen_rec_ids)
        if missing_rec_for_manifest:
            issues.append(
                f"Verifier receipts omitted manifest request_ids: {', '.join(missing_rec_for_manifest)}"
            )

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


_STAGE0_CLAUSE_RE = re.compile(r"\bstage\s*[-_]?\s*0\b|\bstage0_\w+\b", re.IGNORECASE)
_STAGE2_CLAUSE_RE = re.compile(r"\bstage\s*[-_]?\s*2\b|\bverifier\b", re.IGNORECASE)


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
    ambiguous_ids: set[str] = set()
    for _rec in (s0.get("receipts") or []):
        if isinstance(_rec, dict):
            _rid = str(_rec.get("criterion_id") or _rec.get("id") or "").strip()
            if _rid:
                if _rid in receipt_corpus_by_id or _rid in ambiguous_ids:
                    ambiguous_ids.add(_rid)
                    receipt_corpus_by_id.pop(_rid, None)
                else:
                    receipt_corpus_by_id[_rid] = tuple(
                        s for s in (
                            _normalize_ws(str(_rec.get("stdout_tail") or "")),
                            _normalize_ws(str(_rec.get("stderr_tail") or "")),
                        )
                        if s
                    )
    diff_files = {str(f) for f in (s0.get("diff_files") or []) if str(f).strip()}
    s0_passed, s0_skipped = _extract_stage0_counts(s0)
    s2_passed: set[int] = set()
    s2_skipped: set[int] = set()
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
            for m_item in verifier_result.get("manifest") or []:
                if not isinstance(m_item, dict):
                    continue
                m_st_up = str(m_item.get("status") or "").strip().upper()
                if m_st_up in ("CONFIRMED_PASS", "CONFIRMED_DEFECT"):
                    exc_s = str(m_item.get("observed_excerpt") or "")
                    _mrid = str(m_item.get("request_id") or m_item.get("id") or "").strip()
                    if _mrid and _mrid != "?":
                        if _mrid in receipt_corpus_by_id or _mrid in ambiguous_ids:
                            ambiguous_ids.add(_mrid)
                            receipt_corpus_by_id.pop(_mrid, None)
                        else:
                            norm_exc = _normalize_ws(exc_s)
                            if norm_exc:
                                receipt_corpus_by_id[_mrid] = (norm_exc,)
                    ev_cmd_s = str(m_item.get("evidence_command") or m_item.get("command") or "").strip()
                    is_test_runner_cmd = _is_real_test_runner_command(ev_cmd_s)
                    if is_test_runner_cmd:
                        auth_passes = _extract_authentic_runner_passed_counts(exc_s)
                        if auth_passes:
                            s2_passed.update(auth_passes)
                            for sm in _SKIP_COUNT_RE.finditer(exc_s):
                                s2_skipped.add(int(sm.group(1)))

    eff_valid_receipt_ids = (valid_receipt_ids | set(receipt_corpus_by_id.keys())) - ambiguous_ids
    all_valid_passed = s0_passed | s2_passed
    all_valid_skipped = s0_skipped | s2_skipped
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

        raw_cits = [str(c) for c in (d.get("grounded_citations") or []) if str(c).strip()]
        if raw_cits:
            _valid, fab = validate_grounded_citations(
                raw_cits,
                valid_receipt_ids=eff_valid_receipt_ids,
                diff_files=diff_files,
                repo_root=str(repo),
            )
            ambig_used = [c for c in raw_cits if c.strip() in ambiguous_ids]
            if ambig_used:
                fab = [*fab, *ambig_used]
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

        for f in d.get("findings") or []:
            if not isinstance(f, dict):
                continue
            fpath = str(f.get("file") or "").strip()
            fline = f.get("line", "")
            fquote = str(f.get("evidence_quote") or "").strip()
            if fpath:
                q_stat, q_detail = _check_quote_against_file(repo, fpath, fline, fquote)
                if q_stat == "fabricated":
                    if status in ("CLEAN", "MINOR_CITATION_SLIP"):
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
                    if ":" in cs:
                        base_cs, sfx = cs.split(":", 1)
                        base_cs = base_cs.strip()
                        sfx = sfx.strip()
                        if not sfx or not re.fullmatch(r"\d+(?:-\d+)?", sfx):
                            missing_local_rid = True
                            continue
                    else:
                        base_cs = cs
                    if cs in ambiguous_ids or base_cs in ambiguous_ids:
                        missing_local_rid = True
                        continue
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
                    if status in ("CLEAN", "MINOR_CITATION_SLIP"):
                        status = "FABRICATED_CITATION"
                    reliability = "low"
                    session_ok = False
                    flaws.append(f"{f.get('id', '?')}: receipt evidence_quote not found verbatim in cited receipt output")

        if all_valid_passed:
            raw_blob = "\n".join([
                str(d.get("claim") or ""),
                *(str(x) for x in (d.get("evidence") or [])),
            ])
            all_cited_counts = set(_extract_critic_clause_pass_counts(raw_blob))
            text_blob = (
                re.sub(r"`[^`]*`|'[^']*'|\"[^\"]*\"", " ", raw_blob)
                if (all_cited_counts & all_valid_passed)
                else raw_blob
            )
            for clause in re.split(r"[\n;]|(?<=[.!?])\s+", text_blob):
                if not clause.strip():
                    continue
                has_s0_anchor = bool(_STAGE0_CLAUSE_RE.search(clause))
                has_s2_anchor = bool(_STAGE2_CLAUSE_RE.search(clause))
                if has_s0_anchor and not has_s2_anchor:
                    allowed_p = s0_passed
                    allowed_sk = s0_skipped
                elif has_s2_anchor and not has_s0_anchor:
                    allowed_p = s2_passed
                    allowed_sk = s2_skipped
                else:
                    allowed_p = all_valid_passed
                    allowed_sk = all_valid_skipped
                clause_pass_counts = _extract_critic_clause_pass_counts(clause)
                for cnt in clause_pass_counts:
                    if cnt not in allowed_p:
                        if status in ("CLEAN", "MINOR_CITATION_SLIP"):
                            status = "FABRICATED_CITATION"
                        reliability = "low"
                        session_ok = False
                        flaws.append(
                            f"cited {cnt} passed tests, contradicting Stage receipts {sorted(allowed_p)}"
                        )
                for m in _SKIP_COUNT_RE.finditer(clause):
                    scnt = int(m.group(1))
                    if scnt == 0 and not allowed_sk:
                        continue
                    if scnt not in allowed_sk:
                        if status in ("CLEAN", "MINOR_CITATION_SLIP"):
                            status = "FABRICATED_CITATION"
                        reliability = "low"
                        session_ok = False
                        flaws.append(
                            f"cited {scnt} skipped tests, contradicting Stage receipts {sorted(allowed_sk)}"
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
