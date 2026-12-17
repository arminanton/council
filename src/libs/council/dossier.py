"""Ground-Truth Dossier builder for Council v2.0 (0 LLM tokens).

Assembles a single, size-bounded dossier directly from disk + Stage 0 receipts
for Stage 1 stateless critics:
  - Unified diff + changed-file manifest
  - Full numbered enclosing function/class bodies around every diff hunk
    (Python via ``ast``; Rust/JS/TS/Go via brace/signature windowing)
  - Direct callers/importers for changed symbols across the repo
  - Stage 0 receipts (tests, static checks, slop scan, deception, probes)
  - Matching prior entries from the per-project Findings Registry
"""
from __future__ import annotations

import ast
import hashlib
import os
import re
from pathlib import Path
from typing import Any

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_DIFF_FILE_RE = re.compile(r"^diff --git a/(.+?) b/(.+?)$")
_DEF_SIG_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+\"[^\"]+\"\s+)?"
    r"(?:fn|struct|enum|impl|trait|def|class|function|func|type|interface)\s+([A-Za-z_][A-Za-z0-9_]*)"
)

_IGNORE_DIRS = frozenset({
    ".git", ".venv", "venv", "target", "node_modules", "__pycache__",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "build",
})
_CODE_EXTS = frozenset({".py", ".rs", ".ts", ".tsx", ".js", ".jsx", ".go"})


def parse_diff_hunks(diff_text: str) -> dict[str, list[tuple[int, int]]]:
    """Return ``{rel_path: [(start_line, end_line), ...]}`` for added/modified hunks."""
    hunks: dict[str, list[tuple[int, int]]] = {}
    cur_file = ""
    for line in (diff_text or "").splitlines():
        fm = _DIFF_FILE_RE.match(line)
        if fm:
            cur_file = fm.group(2).strip()
            hunks.setdefault(cur_file, [])
            continue
        if line.startswith("+++ "):
            cand = line[4:].strip().removeprefix("b/")
            if cand and cand != "/dev/null":
                cur_file = cand
                hunks.setdefault(cur_file, [])
            continue
        hm = _HUNK_RE.match(line)
        if hm and cur_file:
            start = max(1, int(hm.group(1)))
            count = int(hm.group(2)) if hm.group(2) is not None else 1
            end = start + max(1, count) - 1
            hunks[cur_file].append((start, end))
    return hunks


def _merge_ranges(ranges: list[tuple[int, int]], *, gap: int = 8) -> list[tuple[int, int]]:
    if not ranges:
        return []
    ordered = sorted(ranges)
    merged: list[tuple[int, int]] = [ordered[0]]
    for s, e in ordered[1:]:
        ps, pe = merged[-1]
        if s <= pe + gap:
            merged[-1] = (ps, max(pe, e))
        else:
            merged.append((s, e))
    return merged


def _python_enclosing_ranges(text: str, hunks: list[tuple[int, int]]) -> tuple[list[tuple[int, int]], list[str]]:
    """Use ``ast`` to find full enclosing functions/classes for Python diff hunks."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return [], []
    lines = text.splitlines()
    total = len(lines)
    ranges: list[tuple[int, int]] = []
    symbols: list[str] = []

    nodes: list[ast.AST] = []
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and hasattr(node, "lineno")
            and hasattr(node, "end_lineno")
            and node.end_lineno
        ):
            nodes.append(node)

    for hs, he in hunks:
        matched: list[ast.AST] = []
        for n in nodes:
            ns = int(getattr(n, "lineno", 1))
            ne = int(getattr(n, "end_lineno", ns))
            if ns <= he and ne >= hs:
                matched.append(n)
        if matched:
            # Pick innermost function first, else smallest enclosing class
            matched.sort(key=lambda n: (int(getattr(n, "end_lineno", 0)) - int(getattr(n, "lineno", 0))))
            best = matched[0]
            name = getattr(best, "name", "")
            if name and name not in symbols:
                symbols.append(name)
            ns = max(1, int(getattr(best, "lineno", 1)) - 2)
            ne = min(total, int(getattr(best, "end_lineno", total)) + 1)
            if ne - ns > 180:
                ns = max(ns, hs - 35)
                ne = min(ne, he + 35)
            ranges.append((ns, ne))
        else:
            ranges.append((max(1, hs - 15), min(total, he + 15)))
    return _merge_ranges(ranges), symbols


def _generic_enclosing_ranges(text: str, hunks: list[tuple[int, int]]) -> tuple[list[tuple[int, int]], list[str]]:
    lines = text.splitlines()
    total = len(lines)
    ranges: list[tuple[int, int]] = []
    symbols: list[str] = []
    for hs, he in hunks:
        start = max(1, hs - 20)
        for idx in range(min(hs, total) - 1, max(-1, hs - 80), -1):
            m = _DEF_SIG_RE.match(lines[idx])
            if m:
                start = max(1, idx + 1 - 1)
                sym = m.group(1)
                if sym and sym not in symbols:
                    symbols.append(sym)
                break
        end = min(total, he + 25)
        ranges.append((start, end))
    return _merge_ranges(ranges), symbols


def _extract_numbered_blocks(file_path: Path, hunks: list[tuple[int, int]]) -> tuple[str, list[str]]:
    if not file_path.is_file():
        return "", []
    try:
        raw = file_path.read_bytes()
    except OSError:
        return "", []
    if b"\x00" in raw[:4096] or len(raw) > 512_000:
        return "", []
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    if not lines:
        return "", []
    if not hunks:
        hunks = [(1, min(len(lines), 60))]
    if file_path.suffix == ".py":
        ranges, symbols = _python_enclosing_ranges(text, hunks)
        if not ranges:
            ranges, symbols = _generic_enclosing_ranges(text, hunks)
    else:
        ranges, symbols = _generic_enclosing_ranges(text, hunks)

    blocks: list[str] = []
    for s, e in ranges[:6]:
        chunk = [f"{ln_no:5d}: {lines[ln_no - 1]}" for ln_no in range(s, min(e, len(lines)) + 1)]
        blocks.append(f"--- lines {s}-{min(e, len(lines))} ---\n" + "\n".join(chunk))
    return "\n".join(blocks), symbols


def find_direct_callers(
    repo_root: Path,
    symbols: list[str],
    *,
    exclude_files: set[str] | None = None,
    max_hits: int = 24,
) -> list[str]:
    """Bounded pure-Python scan for direct callers/references of modified symbols."""
    clean_syms = [s for s in symbols if len(s) >= 4 and not s.startswith("test_")][:12]
    if not clean_syms or not repo_root.is_dir():
        return []
    sym_pat = re.compile(r"\b(" + "|".join(re.escape(s) for s in clean_syms) + r")\b")
    excl = {f.replace("\\", "/") for f in (exclude_files or set())}
    hits: list[str] = []
    scanned = 0
    for root, dirs, files in os.walk(repo_root):
        dirs[:] = [d for d in sorted(dirs) if d not in _IGNORE_DIRS and not d.startswith(".")]
        for fn in sorted(files):
            p = Path(root) / fn
            if p.suffix.lower() not in _CODE_EXTS:
                continue
            rel = os.path.relpath(p, repo_root).replace("\\", "/")
            if rel in excl:
                continue
            scanned += 1
            if scanned > 600:
                return hits
            try:
                if p.stat().st_size > 200_000:
                    continue
                content = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for idx, line in enumerate(content.splitlines(), 1):
                if sym_pat.search(line):
                    hits.append(f"{rel}:{idx}: {line.strip()[:140]}")
                    if len(hits) >= max_hits:
                        return hits
    return hits


def build_ground_truth_dossier(
    *,
    repo_root: str | Path,
    diff_text: str,
    diff_files: list[str] | None = None,
    stage0_block: str = "",
    prior_findings_block: str = "",
    max_chars: int = 48_000,
) -> dict[str, Any]:
    """Assemble the shared Ground-Truth Dossier for Stage 1 stateless critics."""
    root = Path(repo_root).expanduser().resolve()
    hunks = parse_diff_hunks(diff_text)
    ordered_files: list[str] = []
    for f in (diff_files or []):
        if f and f not in ordered_files:
            ordered_files.append(f)
    for f in hunks:
        if f not in ordered_files:
            ordered_files.append(f)

    priority_sections: list[str] = []
    if stage0_block.strip():
        priority_sections.append("[STAGE 0 DETERMINISTIC GROUND TRUTH]\n" + stage0_block.strip())
    if prior_findings_block.strip():
        priority_sections.append(prior_findings_block.strip())
    priority_text = "\n\n".join(priority_sections)
    remaining_budget = max(4_000, max_chars - len(priority_text) - 512)

    enclosing_parts: list[str] = []
    all_symbols: list[str] = []
    enclosing_budget = max(2_000, int(remaining_budget * 0.7))
    used_enclosing = 0
    for rel in ordered_files[:20]:
        fp = (root / rel) if not os.path.isabs(rel) else Path(rel)
        block, syms = _extract_numbered_blocks(fp, hunks.get(rel, []))
        for s in syms:
            if s not in all_symbols:
                all_symbols.append(s)
        if not block:
            continue
        section = f"### {rel}\n{block}"
        if used_enclosing + len(section) > enclosing_budget and enclosing_parts:
            enclosing_parts.append(f"### {rel}\n[omitted from dossier due to budget; verify via Stage 2 Verifier if needed]")
            continue
        enclosing_parts.append(section)
        used_enclosing += len(section)

    callers = find_direct_callers(root, all_symbols, exclude_files=set(ordered_files))
    sections: list[str] = list(priority_sections)
    if enclosing_parts:
        sections.append("[ENCLOSING FUNCTIONS & NUMBERED CONTEXT (DIRECT FROM DISK)]\n" + "\n\n".join(enclosing_parts))
    if callers:
        sections.append("[DIRECT CALLERS / CROSS-FILE REFERENCES (STATIC SCAN)]\n" + "\n".join(callers))

    dossier_text = "\n\n".join(sections)
    truncated = False
    if len(dossier_text) > max_chars:
        if len(priority_text) < max_chars - 120:
            tail_budget = max_chars - len(priority_text) - 100
            extra_text = "\n\n".join(sections[len(priority_sections):])
            dossier_text = (
                priority_text
                + ("\n\n" + extra_text[:tail_budget] if tail_budget > 0 and extra_text else "")
                + "\n\n[GROUND-TRUTH DOSSIER TRUNCATED AT CAP]"
            )
        else:
            dossier_text = dossier_text[: max_chars - 80] + "\n\n[GROUND-TRUTH DOSSIER TRUNCATED AT CAP]"
        truncated = True
    digest = hashlib.sha256(dossier_text.encode("utf-8", errors="replace")).hexdigest()
    return {
        "text": dossier_text,
        "symbols": all_symbols,
        "callers_count": len(callers),
        "files_included": len(enclosing_parts),
        "truncated": truncated,
        "sha256": digest,
    }


def prompt_max_chars(provider: str = "agy") -> int:
    """Return the prompt character budget before Adaptive Diff Sharding engages."""
    p = (provider or "").strip().lower()
    default_cap = 165_000 if p in {"agy", "antigravity"} else 120_000
    raw = os.environ.get("COUNCIL_PROMPT_MAX_CHARS", "").strip()
    if not raw:
        return default_cap
    try:
        val = int(raw)
    except ValueError:
        return default_cap
    if val <= 0:
        if os.environ.get("COUNCIL_ALLOW_UNBOUNDED", "").strip().lower() in {"1", "true", "yes"}:
            return 10_000_000
        raise ValueError("COUNCIL_PROMPT_MAX_CHARS must be > 0 unless COUNCIL_ALLOW_UNBOUNDED=1")
    return val


def _extract_diff_block_file(block: str) -> str:
    hdr = block.splitlines()[:12]
    for line in hdr:
        if line.startswith("+++ b/"):
            cand = line[6:].strip()
            if cand and cand != "/dev/null":
                return cand
    for line in hdr:
        if line.startswith("--- a/"):
            cand = line[6:].strip()
            if cand and cand != "/dev/null":
                return cand
    for line in hdr:
        if line.startswith("diff --git "):
            m = re.match(r"^diff --git a/(.+?) b/(.+)$", line)
            if m:
                return m.group(2).strip()
    return ""


def _split_file_block_by_hunks(file_block: str, max_chars: int) -> list[str]:
    """Split a single-file unified diff block on @@ hunk boundaries, then line boundaries if needed."""
    lines = file_block.splitlines(keepends=True)
    header_lines: list[str] = []
    hunks: list[list[str]] = []
    cur_hunk: list[str] | None = None
    for ln in lines:
        if ln.startswith("@@ "):
            if cur_hunk is not None:
                hunks.append(cur_hunk)
            cur_hunk = [ln]
        elif cur_hunk is None:
            header_lines.append(ln)
        else:
            cur_hunk.append(ln)
    if cur_hunk is not None:
        hunks.append(cur_hunk)

    header = "".join(header_lines)
    if not hunks:
        if len(file_block) <= max_chars:
            return [file_block]
        # Pure binary/header block: split by lines cleanly (and chunk oversized single lines)
        line_cap = max(256, max_chars)
        out: list[str] = []
        buf = ""
        for raw_ln in lines:
            pieces_ln = (
                [raw_ln[i : i + line_cap] for i in range(0, len(raw_ln), line_cap)]
                if len(raw_ln) > line_cap
                else [raw_ln]
            )
            for ln in pieces_ln:
                if len(buf) + len(ln) > max_chars and buf:
                    out.append(buf)
                    buf = ""
                buf += ln
        if buf:
            out.append(buf)
        return out or [file_block]

    # Normalize huge single hunks into sub-hunks by lines with header+hunk continuation
    expanded_hunks: list[str] = []
    for h_lines in hunks:
        h_text = "".join(h_lines)
        if len(header) + len(h_text) <= max_chars:
            expanded_hunks.append(h_text)
            continue
        h_head = h_lines[0]
        cont_head = h_head.rstrip("\r\n") + " (shard continuation)\n"
        body_budget = max(256, max_chars - len(header) - len(cont_head) - 16)
        cur_chunk: list[str] = []
        cur_len = 0
        first = True
        for raw_bln in h_lines[1:]:
            if len(raw_bln) > body_budget:
                lead = raw_bln[0] if raw_bln[:1] in ("+", "-", " ") else ""
                slice_w = max(64, body_budget - len(lead) - 1)
                body_str = raw_bln[len(lead) :]
                sub_lines = [
                    lead + body_str[i : i + slice_w] + ("" if body_str[i : i + slice_w].endswith("\n") else "\n")
                    for i in range(0, len(body_str), slice_w)
                ]
            else:
                sub_lines = [raw_bln]
            for bln in sub_lines:
                if cur_chunk and cur_len + len(bln) > body_budget:
                    prefix = h_head if first else cont_head
                    expanded_hunks.append(prefix + "".join(cur_chunk))
                    cur_chunk = []
                    cur_len = 0
                    first = False
                cur_chunk.append(bln)
                cur_len += len(bln)
        if cur_chunk:
            prefix = h_head if first else cont_head
            expanded_hunks.append(prefix + "".join(cur_chunk))

    pieces: list[str] = []
    cur = header
    for h_txt in expanded_hunks:
        if cur != header and len(cur) + len(h_txt) > max_chars:
            pieces.append(cur)
            cur = header + h_txt
        else:
            cur += h_txt
    if cur != header or not pieces:
        pieces.append(cur)
    return pieces


def split_diff_into_shards(
    full_diff: str,
    *,
    max_shard_diff_chars: int = 85_000,
) -> list[dict[str, Any]]:
    """Split a unified diff across file, hunk, and line boundaries with 100% coverage."""
    text = full_diff or ""
    if not text.strip():
        return []
    cap = max(1024, int(max_shard_diff_chars))
    if len(text) <= cap:
        files = [f for f in dict.fromkeys(_extract_diff_block_file(b) for b in re.split(r"(?=^diff --git )", text, flags=re.M) if b.strip()) if f]
        return [{"index": 1, "total": 1, "diff": text, "files": files}]

    raw_blocks = [b for b in re.split(r"(?=^diff --git )", text, flags=re.M) if b]
    if not raw_blocks:
        raw_blocks = [text]

    unit_blocks: list[tuple[str, str]] = []
    for blk in raw_blocks:
        fname = _extract_diff_block_file(blk)
        if len(blk) <= cap:
            unit_blocks.append((fname, blk))
        else:
            for piece in _split_file_block_by_hunks(blk, cap):
                unit_blocks.append((fname, piece))

    packed: list[tuple[list[str], list[str]]] = []
    cur_parts: list[str] = []
    cur_files: list[str] = []
    cur_len = 0
    for fname, piece in unit_blocks:
        if cur_parts and cur_len + len(piece) > cap:
            packed.append((cur_parts, cur_files))
            cur_parts = []
            cur_files = []
            cur_len = 0
        cur_parts.append(piece)
        cur_len += len(piece)
        if fname and fname not in cur_files:
            cur_files.append(fname)
    if cur_parts:
        packed.append((cur_parts, cur_files))

    total = len(packed)
    return [
        {
            "index": idx,
            "total": total,
            "diff": "".join(parts),
            "files": files,
        }
        for idx, (parts, files) in enumerate(packed, 1)
    ]
