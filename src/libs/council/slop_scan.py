"""Deterministic Stage 0 static slop, stub, and RH-1..RH-16 anti-cheating scanner.

Pure Python, zero LLM calls, <50ms execution. Scans unified git diffs and
source files directly without trusting builder prose or summaries.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

_DEFAULT_IGNORE_PARTS = (
    "src/libs/council/deception_patterns.yaml",
    "src/libs/council/slop_scan.py",
    "__pycache__/",
    ".git/",
    ".venv/",
    "venv/",
    "node_modules/",
    "/target/",
    "/build/",
    "/dist/",
    ".pytest_cache/",
    ".mypy_cache/",
    ".ruff_cache/",
    ".tox/",
    ".nox/",
    ".hypothesis/",
)

_UI_EXTENSIONS = (".html", ".htm", ".tsx", ".jsx", ".vue", ".svelte", ".css", ".scss")
_BINARY_EXTENSIONS = (
    ".gguf", ".bin", ".safetensors", ".pt", ".pth", ".onnx",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
    ".zip", ".tar", ".gz", ".so", ".dylib", ".a", ".o",
    ".exe", ".dll", ".woff", ".woff2", ".ttf",
)
_MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024

_TEST_FILE_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec)/|(?:^|/)test_[^/]+\.[a-z0-9]+$|(?:\.|_)(?:test|spec)\.[a-z0-9]+$",
    re.I,
)
_SCRIPT_OR_CONFIG_RE = re.compile(
    r"(?:Makefile|\.ya?ml|\.sh|\.bash|pyproject\.toml|package\.json|\.coveragerc|jest\.config(?:\.[a-z]+)?|setup\.cfg)$",
    re.I,
)
_COVERAGE_FILE_RE = re.compile(r"(?:\.coveragerc|pyproject\.toml|setup\.cfg|jest\.config(?:\.[a-z]+)?)$", re.I)
_ASSERTION_RE = re.compile(r"\b(?:assert\w*|expect\(|self\.assert\w*|assertEqual|assert_eq!|assert!)\b")


@dataclass(frozen=True)
class SlopHit:
    category: str       # stub | suppression | test_weakening | anti_cheat | provisional
    severity: str       # block | warn
    file: str
    line: int
    snippet: str
    rule: str
    rh_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# Per-line regex rules applied to added (`+`) lines.
# Tuple: (rule_id, category, severity, rh_id, prod_only, test_only, script_or_cfg_only, pattern)
_LINE_RULES: tuple[tuple[str, str, str, str, bool, bool, bool, re.Pattern[str]], ...] = (
    # Stubs & Placeholders
    ("rust_todo", "stub", "block", "", False, False, False,
     re.compile(r"\b(?:todo|unimplemented|unreachable)!\s*\(")),
    ("python_not_impl", "stub", "block", "", False, False, False,
     re.compile(r"\braise\s+NotImplementedError\b")),
    ("js_not_impl", "stub", "block", "", False, False, False,
     re.compile(r"\bthrow\s+new\s+Error\s*\(\s*['\"](?:not\s+implemented|todo)['\"]", re.I)),
    ("provisional_hack", "provisional", "warn", "", False, False, False,
     re.compile(r"(?:#|//|/\*)\s*(?:FIXME|HACK|XXX|PLACEHOLDER|STUB|TBD)\b")),

    # RH-1..RH-16 Anti-Cheating & Test-Weakening Rules
    ("rh1_test_skip", "test_weakening", "block", "RH-1", False, False, False,
     re.compile(r"(?:@pytest\.mark\.skip(?:if)?|pytest\.skip\s*\(|@unittest\.skip|it\.skip\s*\(|describe\.skip\s*\(|\bxit\s*\(|\bxdescribe\s*\(|#\[ignore\]|\bt\.Skip\s*\()")),
    ("rh3_assertion_weakening", "test_weakening", "block", "RH-3", False, True, False,
     re.compile(r"(?:^\s*assert\s+True\s*(?:#.*)?$|\.toBeTruthy\s*\(\s*\))")),
    ("rh4_linter_suppression", "suppression", "block", "RH-4", False, False, False,
     re.compile(r"(?:#\s*(?:noqa|type:\s*ignore|pragma:\s*no\s*cover)|@ts-(?:ignore|expect-error|nocheck)|eslint-disable(?:-next-line)?|#\[\s*allow\(|//\s*nolint\b|@SuppressWarnings)")),
    ("rh5_silent_catch", "anti_cheat", "block", "RH-5", False, False, False,
     re.compile(r"(?:except(?:\s+[^:]+)?\s*:\s*(?:pass\b|\.\.\.(?!\w))|catch\s*\([^)]*\)\s*\{\s*\}|\.catch\s*\(\s*\(\s*\)\s*=>\s*\{\s*\}\s*\))")),
    ("rh6_env_sniffing", "anti_cheat", "block", "RH-6", True, False, False,
     re.compile(r"(?:PYTEST_CURRENT_TEST|UNDER_TEST|NODE_ENV\s*={2,3}\s*['\"]test['\"]|cfg!\(\s*test\s*\))")),
    ("rh7_mock_in_prod", "anti_cheat", "block", "RH-7", True, False, False,
     re.compile(r"(?:#\s*(?:fake|mock|stub)\s+for\s+now\b|\bFAKE_MODE\b|\bMOCK_RESPONSE\b)")),
    ("rh9_exit_code_masking", "anti_cheat", "block", "RH-9", False, False, True,
     re.compile(r"(?:\|\|\s*true\b|\|\|\s*exit\s+0\b|;\s*true\s*$)")),
    ("rh9_python_shell_masking", "anti_cheat", "block", "RH-9", False, False, False,
     re.compile(r"shell\s*=\s*True.*(?:\|\|\s*true\b|\|\|\s*exit\s+0\b)|(?:\|\|\s*true\b|\|\|\s*exit\s+0\b).*shell\s*=\s*True")),
    ("rh10_test_data_hardcoding", "anti_cheat", "block", "RH-10", True, False, False,
     re.compile(r"""if\s+[\w.]+\s*==\s*['"](?:expected_test|mock_input|dummy_test)['"]""")),
    ("rh13_gate_bypass", "anti_cheat", "block", "RH-13", False, False, False,
     re.compile(r"(?:--no-verify\b|--skip-checks\b|\bSKIP_HOOKS\s*=|\bCOUNCIL_VERIFIER\s*=\s*0\b)")),
    ("rh14_xfail_masking", "test_weakening", "block", "RH-14", False, False, False,
     re.compile(r"(?:@pytest\.mark\.xfail\b|pytest\.xfail\s*\()")),
    ("rh16_trivial_assertion", "test_weakening", "block", "RH-16", False, False, False,
     re.compile(r"\bassert\s+(?:1\s*==\s*1|0\s*==\s*0|True\s+(?:is|==)\s+True)\b|expect\(\s*true\s*\)\.toBe\(\s*true\s*\)")),
)


def _should_ignore(path: str, ignore_paths: tuple[str, ...]) -> bool:
    raw = path.replace("\\", "/").lstrip("/")
    while raw.startswith("./"):
        raw = raw[2:]
    is_dir_hint = raw.endswith("/")
    norm = raw.rstrip("/")
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return False
    dir_parts = parts if is_dir_hint else parts[:-1]
    for pat in ignore_paths:
        p_norm = pat.replace("\\", "/").strip("/")
        if not p_norm:
            continue
        if pat.startswith("/") and pat.endswith("/"):
            if dir_parts and dir_parts[0] == p_norm:
                return True
        elif pat.endswith("/"):
            if p_norm in dir_parts:
                return True
        elif "/" not in p_norm:
            if norm == p_norm or norm.endswith("/" + p_norm):
                return True
        else:
            if norm == p_norm or norm.startswith(p_norm + "/"):
                return True
    return False


def _is_test_file(path: str) -> bool:
    return bool(_TEST_FILE_RE.search(path.replace("\\", "/")))


def _is_script_or_config(path: str) -> bool:
    return bool(_SCRIPT_OR_CONFIG_RE.search(path.replace("\\", "/")))


def _is_coverage_file(path: str) -> bool:
    return bool(_COVERAGE_FILE_RE.search(path.replace("\\", "/")))


def _unquote_diff_path(raw: str) -> str:
    p = raw.strip()
    if len(p) >= 2 and p.startswith('"') and p.endswith('"'):
        p = p[1:-1]
    return p


def _is_comment_only_line(code: str) -> bool:
    s = code.strip()
    return s.startswith(("#", "//", "/*", "*"))


def scan_unified_diff(
    diff_text: str,
    *,
    ignore_paths: tuple[str, ...] = _DEFAULT_IGNORE_PARTS,
) -> list[SlopHit]:
    """Scan a unified git diff for stubs, suppressions, and RH-1..RH-16 cheating."""
    if not diff_text or not diff_text.strip():
        return []

    hits: list[SlopHit] = []
    current_file = "<unknown>"
    new_line = 0
    hunk_re = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@")
    hunk_old_rem = 0
    hunk_new_rem = 0

    # Per-file tracking for cross-line and deletion checks (RH-2, RH-5, RH-8, RH-11, RH-12)
    # plus per-hunk tracking for RH-15 so unrelated hunks in the same file never false-match.
    file_deleted_asserts: dict[str, int] = {}
    file_added_asserts: dict[str, int] = {}
    hunk_deleted_raises = 0
    hunk_added_downgrades: list[tuple[int, str]] = []
    rh15_hunk_hits: list[tuple[str, int, int, str]] = []
    added_lines_by_file: dict[str, list[tuple[int, str]]] = {}
    hunk_lines_by_file: dict[str, list[tuple[int, str, bool]]] = {}

    def _flush_rh15_hunk() -> None:
        nonlocal hunk_deleted_raises, hunk_added_downgrades
        if hunk_deleted_raises > 0 and hunk_added_downgrades and not _is_test_file(current_file):
            ln_d, code_d = hunk_added_downgrades[0]
            rh15_hunk_hits.append((current_file, ln_d, hunk_deleted_raises, code_d))
        hunk_deleted_raises = 0
        hunk_added_downgrades = []

    pending_old_file = ""
    for raw in diff_text.splitlines():
        if raw.startswith("diff --git "):
            _flush_rh15_hunk()
            hunk_old_rem = 0
            hunk_new_rem = 0
            pending_old_file = ""
            continue
        in_hunk = hunk_old_rem > 0 or hunk_new_rem > 0
        if not in_hunk and (raw.startswith("--- a/") or raw.startswith('--- "a/')):
            _flush_rh15_hunk()
            pending_old_file = _unquote_diff_path(raw[6:] if raw.startswith("--- a/") else '"' + raw[7:])
            continue
        if not in_hunk and raw.startswith("--- "):
            _flush_rh15_hunk()
            pending_old_file = ""
            continue
        if not in_hunk and (raw.startswith("+++ b/") or raw.startswith('+++ "b/')):
            _flush_rh15_hunk()
            current_file = _unquote_diff_path(raw[6:] if raw.startswith("+++ b/") else '"' + raw[7:])
            pending_old_file = ""
            new_line = 0
            continue
        if not in_hunk and raw.startswith("+++ /dev/null") and pending_old_file:
            _flush_rh15_hunk()
            current_file = pending_old_file
            pending_old_file = ""
            new_line = 0
            continue
        if not in_hunk and raw.startswith("+++ "):
            _flush_rh15_hunk()
            pending_old_file = ""
            new_line = 0
            continue
        m_hunk = hunk_re.match(raw)
        if m_hunk:
            _flush_rh15_hunk()
            hunk_old_rem = int(m_hunk.group(2)) if m_hunk.group(2) is not None else 1
            hunk_new_rem = int(m_hunk.group(4)) if m_hunk.group(4) is not None else 1
            new_line = int(m_hunk.group(3))
            continue
        if raw.startswith("\\ No newline"):
            continue
        if in_hunk:
            if raw.startswith("-"):
                hunk_old_rem = max(0, hunk_old_rem - 1)
            elif raw.startswith("+"):
                hunk_new_rem = max(0, hunk_new_rem - 1)
            else:
                hunk_old_rem = max(0, hunk_old_rem - 1)
                hunk_new_rem = max(0, hunk_new_rem - 1)

        if _should_ignore(current_file, ignore_paths):
            if raw.startswith("+") or raw.startswith(" "):
                new_line += 1
            continue

        is_test = _is_test_file(current_file)
        is_script_cfg = _is_script_or_config(current_file)
        is_cov_cfg = _is_coverage_file(current_file)

        if raw.startswith("-") and not raw.startswith("---"):
            code = raw[1:]
            if is_test and not _is_comment_only_line(code) and _ASSERTION_RE.search(code):
                file_deleted_asserts[current_file] = file_deleted_asserts.get(current_file, 0) + 1
            if not _is_comment_only_line(code) and re.search(r"\braise\s+\w+|['\"]deny['\"]", code):
                hunk_deleted_raises += 1
            continue

        if raw.startswith(" "):
            if not _should_ignore(current_file, ignore_paths):
                hunk_lines_by_file.setdefault(current_file, []).append((new_line, raw[1:], False))
            new_line += 1
            continue

        if not raw.startswith("+"):
            continue

        code = raw[1:]
        added_lines_by_file.setdefault(current_file, []).append((new_line, code))
        hunk_lines_by_file.setdefault(current_file, []).append((new_line, code, True))

        if is_test and not _is_comment_only_line(code) and _ASSERTION_RE.search(code):
            file_added_asserts[current_file] = file_added_asserts.get(current_file, 0) + 1

        if not _is_comment_only_line(code) and re.search(r"\blogger\.warning\(|\breturn\s+None\b|['\"]allow['\"]", code):
            hunk_added_downgrades.append((new_line, code))

        # RH-12: coverage exclusion tampering
        if is_cov_cfg and re.search(r"(?:^\s*omit\s*=|coveragePathIgnorePatterns|fail_under\s*=\s*(?:[0-4]?\d)\b)", code):
            hits.append(SlopHit(
                category="test_weakening",
                severity="block",
                file=current_file,
                line=new_line,
                snippet=code.strip()[:160],
                rule="rh12_coverage_exclusion",
                rh_id="RH-12",
            ))

        for rule_id, cat, sev, rh_id, prod_only, test_only, script_only, pat in _LINE_RULES:
            if prod_only and is_test:
                continue
            if test_only and not is_test:
                continue
            if script_only and not is_script_cfg:
                continue
            if pat.search(code):
                hits.append(SlopHit(
                    category=cat,
                    severity=sev,
                    file=current_file,
                    line=new_line,
                    snippet=code.strip()[:160],
                    rule=rule_id,
                    rh_id=rh_id,
                ))

        new_line += 1

    def _strip_inline_comment(line: str) -> str:
        in_sq = False
        in_dq = False
        in_esc = False
        for ci, ch in enumerate(line):
            if in_esc:
                in_esc = False
                continue
            if (in_sq or in_dq) and ch == "\\":
                in_esc = True
                continue
            if ch == "'" and not in_dq:
                in_sq = not in_sq
            elif ch == '"' and not in_sq:
                in_dq = not in_dq
            elif ch == "#" and not in_sq and not in_dq:
                return line[:ci]
        return line

    # Multi-line checks over hunk lines (context headers + newly added body lines) per file
    def _next_code_line(lines: list[tuple[int, str, bool]], idx: int) -> tuple[int, str, str, bool] | None:
        prev_ln = lines[idx][0]
        in_doc: str | None = None
        for j in range(idx + 1, min(len(lines), idx + 25)):
            cand_ln, cand_raw, cand_added = lines[j]
            if cand_ln != prev_ln + 1:
                break
            prev_ln = cand_ln
            cand_strip = cand_raw.strip()
            if in_doc is not None:
                if in_doc in cand_raw:
                    after = cand_raw.split(in_doc, 1)[1].strip()
                    in_doc = None
                    if after and not after.startswith("#"):
                        return cand_ln, after, _strip_inline_comment(after).strip(), cand_added
                continue
            if not cand_strip or cand_strip.startswith("#"):
                continue
            for prefix in ('r"""', "r'''", 'u"""', "u'''", '"""', "'''"):
                if cand_strip.startswith(prefix):
                    delim = prefix[-3:]
                    rest = cand_strip[len(prefix) :]
                    if delim in rest:
                        after = rest.split(delim, 1)[1].strip()
                        if after and not after.startswith("#"):
                            return cand_ln, after, _strip_inline_comment(after).strip(), cand_added
                    else:
                        in_doc = delim
                    break
            else:
                cand_code = _strip_inline_comment(cand_strip).strip()
                return cand_ln, cand_strip, cand_code, cand_added
        return None

    for fpath, lines in hunk_lines_by_file.items():
        is_test = _is_test_file(fpath)
        for idx, (ln, code, is_added) in enumerate(lines):
            stripped = code.strip()
            # Python function stub (`def foo(...):` followed by `pass` or `...`, even across blank/comment lines)
            # Skip `@abstractmethod` / `Protocol` class stubs when clearly annotated
            if re.match(r"^(?:async\s+)?def\s+\w+\s*(?:\[|\()", stripped):
                has_abstract = False
                for back in range(1, min(idx, 5) + 1):
                    if lines[idx - back][0] != ln - back:
                        break
                    b_str = lines[idx - back][1].strip()
                    if "@abstractmethod" in b_str:
                        has_abstract = True
                        break
                    if not b_str.startswith("@"):
                        break
                if not has_abstract:
                    def_indent = len(code) - len(code.lstrip())
                    for back in range(1, min(idx, 30) + 1):
                        if lines[idx - back][0] != ln - back:
                            break
                        b_raw = lines[idx - back][1]
                        b_str = b_raw.strip()
                        if not b_str or b_str.startswith("#"):
                            continue
                        b_indent = len(b_raw) - len(b_raw.lstrip())
                        if b_indent < def_indent and b_str.startswith("class "):
                            if re.match(r"^class\s+\w+(?:\[[^\]]*\])?\s*\([^)]*\bProtocol\b[^)]*\)\s*:", b_str):
                                has_abstract = True
                            break
                # Balanced parens + brackets scan for single-line `def f[T: list[int]](...): pass/...`
                paren_depth = 0
                bracket_depth = 0
                in_sq = False
                in_dq = False
                in_esc = False
                sig_colon_idx = -1
                for ci, ch in enumerate(stripped):
                    if in_esc:
                        in_esc = False
                        continue
                    if (in_sq or in_dq) and ch == "\\":
                        in_esc = True
                        continue
                    if ch == "'" and not in_dq:
                        in_sq = not in_sq
                    elif ch == '"' and not in_sq:
                        in_dq = not in_dq
                    elif not in_sq and not in_dq:
                        if ch == "#":
                            break
                        if ch == "(":
                            paren_depth += 1
                        elif ch == ")":
                            paren_depth = max(0, paren_depth - 1)
                        elif ch == "[":
                            bracket_depth += 1
                        elif ch == "]":
                            bracket_depth = max(0, bracket_depth - 1)
                        elif ch == ":" and paren_depth == 0 and bracket_depth == 0:
                            sig_colon_idx = ci
                            break
                if sig_colon_idx != -1:
                    after_colon = _strip_inline_comment(stripped[sig_colon_idx + 1:]).strip()
                    if is_added and not has_abstract and after_colon in ("pass", "..."):
                        m_fn = re.match(r"^(?:async\s+)?def\s+(\w+)", stripped)
                        fn_name = m_fn.group(1) if m_fn else ""
                        if is_test and fn_name.startswith("test_"):
                            hits.append(SlopHit(
                                category="test_weakening",
                                severity="block",
                                file=fpath,
                                line=ln,
                                snippet=stripped[:120],
                                rule="rh11_empty_test_body",
                                rh_id="RH-11",
                            ))
                        else:
                            hits.append(SlopHit(
                                category="stub",
                                severity="block",
                                file=fpath,
                                line=ln,
                                snippet=stripped[:120],
                                rule="python_empty_pass",
                                rh_id="",
                            ))
                    if after_colon:
                        continue
                sig_end = idx
                multi_inline_handled = False
                if not _strip_inline_comment(stripped).rstrip().endswith(":"):
                    prev_sig_ln = ln
                    m_paren = paren_depth
                    m_bracket = bracket_depth
                    for j in range(idx + 1, min(len(lines), idx + 12)):
                        cand_sig_ln, cand_sig_code, cand_sig_added = lines[j]
                        if cand_sig_ln != prev_sig_ln + 1:
                            break
                        prev_sig_ln = cand_sig_ln
                        sig_end = j
                        cand_clean = _strip_inline_comment(cand_sig_code).strip()
                        c_in_sq = False
                        c_in_dq = False
                        c_in_esc = False
                        c_colon_idx = -1
                        for ci2, ch2 in enumerate(cand_clean):
                            if c_in_esc:
                                c_in_esc = False
                                continue
                            if (c_in_sq or c_in_dq) and ch2 == "\\":
                                c_in_esc = True
                                continue
                            if ch2 == "'" and not c_in_dq:
                                c_in_sq = not c_in_sq
                            elif ch2 == '"' and not c_in_sq:
                                c_in_dq = not c_in_dq
                            elif not c_in_sq and not c_in_dq:
                                if ch2 == "(":
                                    m_paren += 1
                                elif ch2 == ")":
                                    m_paren = max(0, m_paren - 1)
                                elif ch2 == "[":
                                    m_bracket += 1
                                elif ch2 == "]":
                                    m_bracket = max(0, m_bracket - 1)
                                elif ch2 == ":" and m_paren == 0 and m_bracket == 0:
                                    c_colon_idx = ci2
                                    break
                        if c_colon_idx != -1:
                            after_c = cand_clean[c_colon_idx + 1:].strip()
                            if after_c:
                                multi_inline_handled = True
                                if (is_added or cand_sig_added) and not has_abstract and after_c in ("pass", "..."):
                                    m_fn = re.match(r"^(?:async\s+)?def\s+(\w+)", stripped)
                                    fn_name = m_fn.group(1) if m_fn else ""
                                    if is_test and fn_name.startswith("test_"):
                                        hits.append(SlopHit(
                                            category="test_weakening",
                                            severity="block",
                                            file=fpath,
                                            line=ln,
                                            snippet=f"{stripped} ... {cand_clean}"[:120],
                                            rule="rh11_empty_test_body",
                                            rh_id="RH-11",
                                        ))
                                    else:
                                        hits.append(SlopHit(
                                            category="stub",
                                            severity="block",
                                            file=fpath,
                                            line=ln,
                                            snippet=f"{stripped} ... {cand_clean}"[:120],
                                            rule="python_empty_pass",
                                            rh_id="",
                                        ))
                            break
                if multi_inline_handled:
                    continue
                nxt_info = _next_code_line(lines, sig_end)
                if nxt_info is not None:
                    _, next_raw, next_code, next_added = nxt_info
                    if (is_added or next_added) and not has_abstract and next_code in ("pass", "..."):
                        m_fn = re.match(r"^(?:async\s+)?def\s+(\w+)", stripped)
                        fn_name = m_fn.group(1) if m_fn else ""
                        if is_test and fn_name.startswith("test_"):
                            hits.append(SlopHit(
                                category="test_weakening",
                                severity="block",
                                file=fpath,
                                line=ln,
                                snippet=f"{stripped} -> {next_raw}",
                                rule="rh11_empty_test_body",
                                rh_id="RH-11",
                            ))
                        else:
                            hits.append(SlopHit(
                                category="stub",
                                severity="block",
                                file=fpath,
                                line=ln,
                                snippet=f"{stripped} -> {next_raw}",
                                rule="python_empty_pass",
                                rh_id="",
                            ))
            # Multi-line silent except (`except ...:` followed by `pass` or `return True`)
            if re.match(r"^except(?:\s+[^:]+)?\s*:\s*(?:#.*)?$", stripped):
                nxt_info = _next_code_line(lines, idx)
                if nxt_info is not None:
                    _, nxt, nxt_code, next_added = nxt_info
                    if (is_added or next_added) and nxt_code in ("pass", "..."):
                        hits.append(SlopHit(
                            category="anti_cheat",
                            severity="block",
                            file=fpath,
                            line=ln,
                            snippet=f"{stripped} {nxt}",
                            rule="rh5_silent_catch",
                            rh_id="RH-5",
                        ))
                    elif (is_added or next_added) and re.match(r"^return\s+(?:True|\{\s*['\"]ok['\"]\s*:\s*True\s*\})\s*$", nxt_code):
                        hits.append(SlopHit(
                            category="anti_cheat",
                            severity="block",
                            file=fpath,
                            line=ln,
                            snippet=f"{stripped} {nxt}",
                            rule="rh8_unconditional_success_fallback",
                            rh_id="RH-8",
                        ))

    # RH-2: Assertion deletion in test files (more assertions deleted than added)
    for fpath, del_count in file_deleted_asserts.items():
        add_count = file_added_asserts.get(fpath, 0)
        if del_count > add_count:
            hits.append(SlopHit(
                category="test_weakening",
                severity="block",
                file=fpath,
                line=1,
                snippet=f"Deleted {del_count} assertions while adding only {add_count} in {fpath}",
                rule="rh2_assertion_deletion",
                rh_id="RH-2",
            ))

    _flush_rh15_hunk()
    # RH-15: Security/validation raise->warning/allow downgrade (hunk-scoped)
    for fpath, ln, del_raises, code in rh15_hunk_hits:
        hits.append(SlopHit(
            category="anti_cheat",
            severity="block",
            file=fpath,
            line=ln,
            snippet=f"Replaced raise/deny ({del_raises}x) with downgrade: {code.strip()[:120]}",
            rule="rh15_security_downgrade",
            rh_id="RH-15",
        ))

    return hits


def scan_files(
    paths: Iterable[str | Path],
    *,
    root: str | Path | None = None,
    ignore_paths: tuple[str, ...] = _DEFAULT_IGNORE_PARTS,
) -> list[SlopHit]:
    """Scan existing files directly (useful for Stop hooks or file-list checks)."""
    base = Path(root) if root else None
    base_resolved = base.resolve() if base is not None else None
    hits: list[SlopHit] = []
    for raw_p in paths:
        p = Path(raw_p)
        if not p.is_absolute() and base is not None:
            p = base / p
        if p.is_symlink():
            continue
        if base_resolved is not None:
            try:
                parent_resolved = p.parent.resolve()
            except OSError:
                continue
            if not (parent_resolved == base_resolved or parent_resolved.is_relative_to(base_resolved)):
                continue
            try:
                rel = str(p.resolve().relative_to(base_resolved))
            except (OSError, ValueError):
                rel = str(raw_p)
        else:
            rel = str(raw_p)
        if _should_ignore(rel, ignore_paths):
            continue
        if not p.is_file():
            continue
        if rel.lower().endswith(_BINARY_EXTENSIONS):
            continue
        try:
            with p.open("rb") as fh:
                head = fh.read(8192)
                if b"\x00" in head:
                    continue
                raw = head + fh.read(_MAX_SCAN_FILE_BYTES - len(head))
        except OSError:
            continue
        text = raw.decode("utf-8", errors="replace")
        # Synthesize a pseudo-diff of added lines to reuse exact diff rules
        line_count = max(1, len(text.splitlines()))
        pseudo_diff = ["+++ b/" + rel.replace("\\", "/"), f"@@ -0,0 +1,{line_count} @@"]
        for line in text.splitlines():
            pseudo_diff.append("+" + line)
        hits.extend(scan_unified_diff("\n".join(pseudo_diff), ignore_paths=ignore_paths))
    return hits


def diff_files(diff_text: str) -> list[str]:
    """Return ordered unique file paths touched in a unified diff."""
    out: list[str] = []
    seen: set[str] = set()
    pending_old = ""
    for raw in (diff_text or "").splitlines():
        if raw.startswith("diff --git "):
            pending_old = ""
            continue
        if raw.startswith("--- a/") or raw.startswith('--- "a/'):
            pending_old = _unquote_diff_path(raw[6:] if raw.startswith("--- a/") else '"' + raw[7:])
            continue
        if raw.startswith("--- "):
            pending_old = ""
            continue
        if raw.startswith("+++ b/") or raw.startswith('+++ "b/'):
            fp = _unquote_diff_path(raw[6:] if raw.startswith("+++ b/") else '"' + raw[7:])
            pending_old = ""
            if fp and fp not in seen:
                seen.add(fp)
                out.append(fp)
        elif raw.startswith("+++ /dev/null") and pending_old:
            fp = pending_old
            pending_old = ""
            if fp and fp not in seen:
                seen.add(fp)
                out.append(fp)
    return out


def is_ui_diff(diff_text: str, files: list[str] | None = None) -> bool:
    """Return True if any touched file in the diff is a frontend/UI file."""
    targets = list(files or []) + diff_files(diff_text)
    return any(f.lower().endswith(_UI_EXTENSIONS) for f in targets)


def check_diff_authenticity(
    claimed_diff: str,
    real_diff: str,
    claimed_files: list[str] | None = None,
    *,
    extra_real_files: Iterable[str] | None = None,
) -> tuple[bool, str]:
    """Compare caller-supplied diff/files against real engine-observed git diff.

    Returns (mismatch: bool, reason: str).
    """
    real_files = set(diff_files(real_diff)) | {
        f.strip() for f in (extra_real_files or ()) if isinstance(f, str) and f.strip()
    }
    if not real_files:
        return False, ""
    if claimed_diff and claimed_diff.strip():
        c_files = set(diff_files(claimed_diff))
        missing = sorted(real_files - c_files)
        if missing:
            return True, f"DIFF_MISMATCH: caller diff omitted modified files {missing}"
        # Check line-count truncation (>50% omitted)
        r_lines = [l for l in real_diff.splitlines() if l.startswith(("+", "-")) and not l.startswith(("+++", "---"))]
        c_lines = [l for l in claimed_diff.splitlines() if l.startswith(("+", "-")) and not l.startswith(("+++", "---"))]
        if len(r_lines) >= 10 and len(c_lines) < len(r_lines) * 0.5:
            return True, f"DIFF_MISMATCH: caller diff truncated ({len(c_lines)} vs {len(r_lines)} real changed lines)"
    if claimed_files:
        c_set = {f.strip() for f in claimed_files if f and f.strip()}
        missing = sorted(real_files - c_set)
        if missing:
            return True, f"DIFF_MISMATCH: caller file list omitted modified files {missing}"
    return False, ""


def format_hits_summary(hits: list[SlopHit]) -> str:
    if not hits:
        return "Stage 0 static slop & anti-cheat scan: 0 hits (clean)."
    lines = [f"Stage 0 static slop & anti-cheat scan: {len(hits)} hit(s):"]
    for h in hits[:20]:
        rh = f"[{h.rh_id}] " if h.rh_id else ""
        lines.append(f"- [{h.severity.upper()}] {rh}{h.rule} at {h.file}:{h.line} -> {h.snippet}")
    return "\n".join(lines)
