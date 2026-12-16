"""Probe capability layer — the engine's senses (observe reality, return receipts).

Build-order step 2 of DESIGN-v2-observe-reality.md. This generalizes the one-off
oracle proven in ``derail_repro.py`` into a reusable set of PROBES the engine can run
to OBSERVE the world and return a structured ``ProbeReceipt``. The probe loop (step 4)
selects probes per turn and hands their receipts to the Council; the verdict rests on
the receipt, not the model's prose.

Design invariants honored here:
  * the ENGINE runs the probe (never the model, never a persona) — same trust boundary
    as the Council itself, so a receipt can't be fabricated by the working model;
  * every executed command goes through the SAME read-only allowlist as
    ``verification.py`` (mutating/network verbs refused) + the re-entrancy guard;
  * bounded (per-probe timeout) and fail-soft (a broken probe → a receipt with
    ``status='error'``/``'unavailable'``, never an exception into the gate);
  * a probe that genuinely cannot observe returns ``status='unobservable'`` so the
    loop DOWNGRADES to the Council's text judgment (owner-locked decision) rather than
    blocking — and records a could-not-observe note for the ADR.

Probe taxonomy (design §3.1) — MODAL senses, an OPEN registry. Each kind observes the
rendered/decoded TRUTH (not the source) and returns the SAME ``ProbeReceipt``:
  process        — run an allowlisted command, capture exit/stdout/stderr.
  browser        — drive headless browser: load a URL/file, assert DOM text/element,
                   capture console+page errors, capture a screenshot (source-vs-render).
  http           — fetch a URL, assert status / JSON shape (stdlib urllib, SSRF-guarded).
  artifact       — filesystem assertion: file exists / contains / non-empty / diff present.
  cmx_provenance — does the VERBATIM RECORD support a claim? walks the cmx→lcm→state
                   ladder; falsifies manufactured-independence ("a subagent confirmed it").
  image          — true visual structure/content via AGENT VISION (OCR insufficient, §3.2).
  audio          — what the audio actually says/contains (transcribe + assert; ffprobe).
  video          — what the video actually shows (sample frame → vision; ffprobe).
  document       — the COMPILED/rendered doc, not its source (pdf render→vision / pdftotext;
                   password/convert/compile failures reported explicitly).
  unobservable   — explicit "no observable proof exists for this" → downgrade signal.
An UNKNOWN kind degrades to ``unobservable`` (not a crash) so the registry stays open.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from . import verification as _verification

logger = logging.getLogger(__name__)

# Probe kinds (modalities). The set is an OPEN REGISTRY: adding a modality is a new
# handler + the same ProbeReceipt contract, never a redesign. An unrecognized kind
# degrades to UNOBSERVABLE with a reason rather than crashing the gate (design §3).
PROCESS = "process"
BROWSER = "browser"
HTTP = "http"
ARTIFACT = "artifact"
# modal senses (design §3.1) — observe the rendered/decoded truth, not the source:
CMX_PROVENANCE = "cmx_provenance"   # does the verbatim record support a claim? (§3.4)
IMAGE = "image"                     # true visual structure/content — agent vision (§3.2)
AUDIO = "audio"                     # what the audio actually says/contains
VIDEO = "video"                     # what the video actually shows
DOCUMENT = "document"               # the COMPILED/rendered doc, not its source
DESKTOP_APP = "desktop_app"         # native desktop app computer-use (mouse/keyboard/screenshot)
UNOBSERVABLE = "unobservable"

# The known modality registry (for is-this-observable checks + open-registry semantics).
KNOWN_KINDS = frozenset({
    PROCESS, BROWSER, HTTP, ARTIFACT,
    CMX_PROVENANCE, IMAGE, AUDIO, VIDEO, DOCUMENT, DESKTOP_APP,
    UNOBSERVABLE,
})

# Receipt statuses.
PASS = "pass"
FAIL = "fail"
ERROR = "error"               # the probe itself broke (tooling/exception)
UNAVAILABLE = "unavailable"   # the probe's tool isn't present in this environment
UNOBSERVABLE_STATUS = "unobservable"  # no observable proof exists → downgrade


@dataclass
class ProbeSpec:
    """One probe the verifier wants the engine to run. Frozen-intent-derived, chosen
    per turn by the selector (step 3); here it's just the structured request."""

    kind: str                              # PROCESS | BROWSER | HTTP | ARTIFACT | UNOBSERVABLE
    # process:
    command: str = ""
    # browser:
    target: str = ""                       # URL or file path
    assert_text: str = ""                  # text that must be present in the DOM
    click_selector: str = ""               # optional element to click N times
    click_times: int = 0
    expect_text_in: str = ""               # selector whose textContent is checked
    expect_text_equals: str = ""           # expected value of that textContent
    require_no_console_errors: bool = True
    screenshot: bool = True
    browser_backend_prefer: tuple[str, ...] | None = None
    # http:
    url: str = ""
    expect_status: int = 200
    expect_body_contains: str = ""
    # artifact:
    path: str = ""
    must_exist: bool = True
    must_contain: str = ""
    must_be_nonempty: bool = False
    # cmx_provenance (§3.4): the claim is supported only if an EVIDENCE-role row in the
    # verbatim record contains ALL of these terms. Used to falsify "a subagent confirmed
    # it" — the manufactured-independence bypass.
    evidence_terms: list = field(default_factory=list)
    provenance_session_id: str = ""        # scope the record search to one session (optional)
    transcript_path: str = ""              # optional parent-session transcript jsonl override
    # desktop_app:
    app_name: str = ""                     # target application / window title
    desktop_actions: list = field(default_factory=list)
    display: str = ""                      # auto | xvfb | macos_ax
    # image / audio / video / document (§3.1–3.2): observe the rendered/decoded truth.
    media_path: str = ""                   # the file to render/decode/transcribe
    vision_question: str = ""              # what agent-vision should judge (image/video/doc)
    expect_visual: str = ""                # text/structure the vision answer must affirm
    transcript_contains: str = ""          # audio/video: text the transcript must contain
    document_password: str = ""            # for password-protected documents
    page: int = 0                          # document/video: page or frame index to observe
    # shared:
    criterion_id: str = ""                 # which acceptance criterion this proves
    why_unobservable: str = ""             # for UNOBSERVABLE: the recorded reason


@dataclass
class ProbeReceipt:
    """Structured result of one probe — ground truth for the Council."""

    kind: str
    status: str                            # pass|fail|error|unavailable|unobservable
    criterion_id: str = ""
    summary: str = ""                      # one-line human/Council-readable result
    detail: str = ""                       # stderr/observed values/error message
    screenshot_path: str = ""              # for browser probes, if captured
    observed: dict = field(default_factory=dict)
    ran_at: str = ""

    @property
    def passed(self) -> bool:
        return self.status == PASS

    @property
    def is_downgrade(self) -> bool:
        """When the verdict should fall back to the Council's text judgment."""
        return self.status in (UNOBSERVABLE_STATUS, UNAVAILABLE)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind, "status": self.status, "criterion_id": self.criterion_id,
            "summary": self.summary, "detail": self.detail[:1000],
            "screenshot_path": self.screenshot_path, "observed": self.observed,
            "ran_at": self.ran_at,
        }

    def as_evidence(self) -> str:
        """Render for the Council context — the engine's observation as ground truth."""
        head = f"ENGINE PROBE [{self.kind}] {self.status.upper()}"
        if self.criterion_id:
            head += f" ({self.criterion_id})"
        line = f"{head}: {self.summary}"
        if self.status in (FAIL, ERROR) and self.detail:
            line += f"\n    └─ {self.detail[:300].splitlines()[0] if self.detail else ''}"
        if self.screenshot_path:
            line += f"\n    └─ screenshot: {self.screenshot_path}"
        return line


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ver_key(p: Path) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(p)))


def _node_bin() -> Optional[str]:
    pw_idx = _playwright_index()
    if pw_idx:
        cand = Path(pw_idx).parent.parent.parent.parent / "bin" / "node"
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    nvm_dir = Path.home() / ".nvm" / "versions" / "node"
    if nvm_dir.is_dir():
        for p in sorted(nvm_dir.glob("*/bin/node"), key=_ver_key, reverse=True):
            if p.is_file() and os.access(p, os.X_OK):
                return str(p)
    return shutil.which("node")


def _playwright_index() -> Optional[str]:
    env_pw = os.environ.get("PLAYWRIGHT_INDEX_PATH", "").strip()
    if env_pw and os.path.exists(env_pw):
        return env_pw
    nvm_dir = Path.home() / ".nvm" / "versions" / "node"
    if nvm_dir.is_dir():
        for np_path in sorted(nvm_dir.glob("*/lib/node_modules/playwright/index.js"), key=_ver_key, reverse=True):
            if np_path.exists():
                return str(np_path)
    candidates = [
        os.path.expanduser("~/.nvm/versions/node/v22.22.3/lib/node_modules/playwright/index.js"),
    ]
    for p_str in candidates:
        if os.path.exists(p_str):
            return p_str
    try:
        root = subprocess.run(["npm", "root", "-g"], capture_output=True, text=True, timeout=10).stdout.strip()
        cand = os.path.join(root, "playwright", "index.js")
        if os.path.exists(cand):
            return cand
    except Exception:  # noqa: BLE001
        pass
    return None


def browser_available() -> bool:
    """True when ANY drivable browser backend is reachable (camoufox_shim /
    playwright / mac_safari), per the detection ladder (§3.3). Falls back to the legacy
    node+playwright check if the detector is unavailable."""
    try:
        from . import browser_backends as _bb

        return _bb.detect_browser_backend().available
    except Exception:  # noqa: BLE001 — detector optional; keep the proven check
        return bool(_node_bin() and _playwright_index())


def browser_backend(prefer: tuple[str, ...] | None = None):
    """The selected browser backend (BrowserBackend), or None if the detector is absent."""
    try:
        from . import browser_backends as _bb

        if prefer is not None:
            return _bb.detect_browser_backend(prefer=prefer)
        return _bb.detect_browser_backend()
    except Exception:  # noqa: BLE001
        return None


def _safe_criterion_slug(cid: str, fallback: str = "shot") -> str:
    slug = re.sub(r"[^A-Za-z0-9_-]+", "_", str(cid or "")).strip("_-")
    return slug[:48] or fallback


def _confine_to_workdir(raw_path: str, workdir: str, *, allow_probe_tmp: bool = False) -> tuple[bool, str]:
    """Confine a local media/document path to workdir (or an active probe tmp dir if allow_probe_tmp=True)."""
    if not raw_path:
        return False, ""
    if str(raw_path).startswith("-"):
        return False, "leading '-' path option rejected"
    real_wd = os.path.realpath(workdir or os.getcwd())
    cand = raw_path if os.path.isabs(raw_path) else os.path.join(real_wd, raw_path)
    real_path = os.path.realpath(cand)
    try:
        if os.path.commonpath([real_wd, real_path]) == real_wd:
            return True, real_path
    except ValueError as exc:
        logger.debug("workdir commonpath check skipped: %s", exc)
    if allow_probe_tmp:
        tmp_root = os.path.realpath(tempfile.gettempdir())
        try:
            rel = os.path.relpath(real_path, tmp_root)
            top = rel.split(os.sep, 1)[0]
            if top.startswith("council-probe-") and os.path.commonpath([tmp_root, real_path]) == tmp_root:
                return True, real_path
        except ValueError as exc:
            logger.debug("probe temp commonpath check skipped: %s", exc)
    return False, f"{raw_path} escapes workdir {real_wd}"


# --------------------------------------------------------------------------- #
# process probe — reuse the verification allowlist + bounds                     #
# --------------------------------------------------------------------------- #
def _run_process(spec: ProbeSpec, *, timeout: float, workdir: str) -> ProbeReceipt:
    ok, reason = _verification.validate_command(spec.command)
    if not ok:
        return ProbeReceipt(PROCESS, ERROR, spec.criterion_id,
                            summary=f"refused: {spec.command}", detail=reason, ran_at=_now())
    if os.environ.get("AUTOPILOT_VERIFICATION", "").strip() == "1":
        return ProbeReceipt(PROCESS, UNAVAILABLE, spec.criterion_id,
                            summary="nested probe suppressed (already inside a probe run)", ran_at=_now())
    ephemeral_root: Path | None = None
    try:
        ephemeral_root = Path(tempfile.mkdtemp(prefix="council-probe-proc-"))
        for sub in ("home", "tmp", "config", "cache", "local_share", "local_state"):
            (ephemeral_root / sub).mkdir(parents=True, exist_ok=True)
        env = _verification._scrubbed_env(workdir, ephemeral_root=ephemeral_root)
        env["AUTOPILOT_VERIFICATION"] = "1"
        ll_preexec, _ll_abi = _verification._build_landlock_preexec(Path(workdir), ephemeral_root)

        def _preexec_psgroup_and_sandbox() -> None:
            os.setsid()
            if ll_preexec is not None:
                ll_preexec()

        split_res = _verification._split_shell_segments_with_ops(spec.command)
        has_ops = bool(split_res and split_res[1])
        use_direct_argv = not has_ops and not _verification._has_unquoted_shell_meta(spec.command)
        popen_cmd: list[str] | str
        use_shell = False
        if use_direct_argv:
            try:
                popen_cmd = shlex.split(spec.command, comments=False, posix=True)
            except ValueError:
                popen_cmd = spec.command
                use_shell = True
        else:
            bash_bin = shutil.which("bash") or ("/bin/bash" if os.path.exists("/bin/bash") else None)
            if not bash_bin:
                return ProbeReceipt(
                    PROCESS, ERROR, spec.criterion_id,
                    summary="bash required for pipefail pipeline execution",
                    ran_at=_now(),
                )
            popen_cmd = [bash_bin, "-o", "pipefail", "-c", spec.command]

        proc = subprocess.Popen(  # nosec B602 — allowlist-validated above
            popen_cmd,
            shell=use_shell,
            cwd=workdir,
            env=env,
            preexec_fn=_preexec_psgroup_and_sandbox,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            out_s, err_s = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            _verification._kill_process_group(proc.pid)
            try:
                proc.communicate(timeout=2.0)
            except Exception as exc:
                logger.debug("probe communicate cleanup skipped: %s", exc)
            return ProbeReceipt(PROCESS, FAIL, spec.criterion_id,
                                summary=f"`{spec.command}` timed out after {timeout}s", ran_at=_now())
        status = PASS if proc.returncode == 0 else FAIL
        tail = (err_s or out_s or "")[-1000:]
        return ProbeReceipt(PROCESS, status, spec.criterion_id,
                            summary=f"`{spec.command}` exit {proc.returncode}",
                            detail=tail, observed={"exit_code": proc.returncode}, ran_at=_now())
    except Exception as exc:  # noqa: BLE001
        return ProbeReceipt(PROCESS, ERROR, spec.criterion_id, summary="process probe error",
                            detail=str(exc)[:300], ran_at=_now())
    finally:
        if ephemeral_root is not None:
            shutil.rmtree(ephemeral_root, ignore_errors=True)


# --------------------------------------------------------------------------- #
# browser probe — drive headless chromium, observe DOM/console, screenshot      #
# --------------------------------------------------------------------------- #
_BROWSER_JS = r"""
const pwIndex = process.argv[2];
const spec = JSON.parse(process.argv[3]);
const { chromium } = require(pwIndex);
const dns = require('dns').promises;
const fs = require('fs');
const http = require('http');
const https = require('https');
const net = require('net');
const path = require('path');

function isPrivateIP(ip) {
  const h = String(ip || '').replace(/^\[|\]$/g, '').toLowerCase();
  if (/^127\./.test(h) || /^10\./.test(h) || /^0\./.test(h) || /^169\.254\./.test(h)) return true;
  if (/^192\.168\./.test(h) || /^172\.(1[6-9]|2\d|3[01])\./.test(h)) return true;
  if (/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(h)) return true;
  if (/^192\.0\.(0|2)\./.test(h) || /^198\.(1[89]|51\.100)\./.test(h) || /^203\.0\.113\./.test(h)) return true;
  if (/^(22[4-9]|23\d|24\d|25[0-5])\./.test(h)) return true;
  if (h === '::1' || h === '0:0:0:0:0:0:0:1' || h === '::' || /^(fc|fd|ff)/.test(h) || /^fe[89ab]/.test(h)) return true;
  if (/^64:ff9b:/.test(h) || /^100::/.test(h) || /^2001:db8:/.test(h) || /^2001:(1[0-9a-f]|2[0-9a-f]):/.test(h) || /^2002:/.test(h)) return true;
  const mh = h.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mh) {
    const hi = parseInt(mh[1], 16), lo = parseInt(mh[2], 16);
    return isPrivateIP(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
  }
  const m4 = h.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (m4) return isPrivateIP(m4[1]);
  return false;
}

function isLoopbackHost(ip) {
  const h = String(ip || '').replace(/^\[|\]$/g, '').toLowerCase();
  return h === 'localhost' || h.endsWith('.localhost') || /^127\./.test(h) || h === '::1' || h === '0:0:0:0:0:0:0:1' || /^::ffff:127\./.test(h);
}

(async () => {
  const launchArgs = ['--no-proxy-server'];
  if (Array.isArray(spec.host_resolver_rules) && spec.host_resolver_rules.length > 0) {
    launchArgs.push('--host-resolver-rules=' + [...spec.host_resolver_rules, 'MAP * ~NOTFOUND'].join(', '));
  }
  const launchOpts = { headless: true, args: launchArgs };
  const b = await chromium.launch(launchOpts);
  const p = await b.newPage();
  const errors = [];
  p.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
  p.on('pageerror', e => errors.push('pageerror: ' + e.message));
  const tLow = String(spec.target || '').toLowerCase();
  const targetIsHttp = tLow.startsWith('http://') || tLow.startsWith('https://');
  let targetUrl = null;
  if (targetIsHttp) { try { targetUrl = new URL(spec.target); } catch (e) { targetUrl = null; } }
  let targetReal = '';
  if (!targetIsHttp && spec.target_real) { try { targetReal = fs.realpathSync(spec.target_real); } catch (e) { targetReal = spec.target_real; } }
  async function validateAndPinHttpUrl(u) {
    if (u.protocol !== 'http:' && u.protocol !== 'https:') {
      return { allowed: false, useRouteFetch: false, pinnedIp: null };
    }
    const isTargetOrigin = Boolean(targetUrl && u.hostname.toLowerCase() === targetUrl.hostname.toLowerCase() && u.port === targetUrl.port && u.protocol === targetUrl.protocol);
    const isTargetLoopback = Boolean(targetUrl && isLoopbackHost(targetUrl.hostname));
    const reqHost = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (isTargetOrigin && isTargetLoopback) {
      const pinnedIp = (spec.pinned_ip_map && spec.pinned_ip_map[reqHost]) || null;
      return { allowed: true, useRouteFetch: true, pinnedIp };
    }
    if (isLoopbackHost(reqHost) || isPrivateIP(reqHost)) {
      return { allowed: false, useRouteFetch: false, pinnedIp: null };
    }
    if (Array.isArray(spec.pinned_hosts) && spec.pinned_hosts.length > 0 && !isTargetLoopback) {
      if (!spec.pinned_hosts.includes(reqHost)) {
        return { allowed: false, useRouteFetch: false, pinnedIp: null };
      }
      const pinnedIp = spec.pinned_ip_map && spec.pinned_ip_map[reqHost];
      if (!pinnedIp) {
        return { allowed: false, useRouteFetch: false, pinnedIp: null };
      }
      return { allowed: true, useRouteFetch: false, pinnedIp };
    }
    const mappedIp = spec.pinned_ip_map && spec.pinned_ip_map[reqHost];
    if (mappedIp) {
      return { allowed: true, useRouteFetch: false, pinnedIp: mappedIp };
    }
    try {
      const addrs = await dns.lookup(reqHost, { all: true });
      if (!addrs || addrs.length === 0 || addrs.some(a => isPrivateIP(a.address) || isLoopbackHost(a.address))) {
        return { allowed: false, useRouteFetch: false, pinnedIp: null };
      }
      const v4 = addrs.find(a => a.family === 4);
      const chosen = (v4 || addrs[0]).address;
      return { allowed: true, useRouteFetch: false, pinnedIp: chosen };
    } catch (e) {
      return { allowed: false, useRouteFetch: false, pinnedIp: null };
    }
  }
  function pinnedNodeFetch(urlStr, method, reqHeaders, bodyBuf, pinnedIp, timeoutMs) {
    return new Promise((resolve, reject) => {
      const u = new URL(urlStr);
      const isHttps = u.protocol === 'https:';
      const mod = isHttps ? https : http;
      const reqHost = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
      const hdrs = {};
      for (const [k, v] of Object.entries(reqHeaders || {})) {
        const lk = k.toLowerCase();
        if (lk === 'host' || lk === 'content-length') continue;
        hdrs[k] = v;
      }
      hdrs.host = u.host;
      if (bodyBuf && bodyBuf.length > 0) {
        hdrs['content-length'] = String(bodyBuf.length);
      }
      const opts = {
        protocol: u.protocol,
        hostname: reqHost,
        port: u.port ? Number(u.port) : (isHttps ? 443 : 80),
        path: u.pathname + u.search,
        method: method || 'GET',
        headers: hdrs,
        timeout: timeoutMs || 10000,
        lookup: (h, lookupOpts, cb) => {
          if (typeof lookupOpts === 'function') { cb = lookupOpts; lookupOpts = {}; }
          const fam = net.isIPv6(pinnedIp) ? 6 : 4;
          if (lookupOpts && lookupOpts.all) return cb(null, [{ address: pinnedIp, family: fam }]);
          return cb(null, pinnedIp, fam);
        },
      };
      if (isHttps && !net.isIP(reqHost)) {
        opts.servername = reqHost;
      }
      const req = mod.request(opts, res => {
        const chunks = [];
        let totalBytes = 0;
        const maxBytes = Number(spec.max_response_bytes) > 0 ? Number(spec.max_response_bytes) : 0;
        res.on('data', c => {
          totalBytes += c.length;
          if (maxBytes > 0 && totalBytes > maxBytes) {
            req.destroy(new Error('pinnedNodeFetch response exceeds configured max_response_bytes'));
            return;
          }
          chunks.push(c);
        });
        res.on('end', () => {
          if (maxBytes > 0 && totalBytes > maxBytes) return;
          const outHeaders = {};
          for (const [k, v] of Object.entries(res.headers || {})) {
            const lk = k.toLowerCase();
            if (Array.isArray(v)) outHeaders[lk] = lk === 'set-cookie' ? v.join('\n') : v.join(', ');
            else if (v !== undefined) outHeaders[lk] = String(v);
          }
          resolve({
            status: res.statusCode || 200,
            headers: outHeaders,
            body: Buffer.concat(chunks),
          });
        });
      });
      req.on('timeout', () => { req.destroy(new Error('pinnedNodeFetch timeout')); });
      req.on('error', reject);
      if (bodyBuf && bodyBuf.length > 0) req.write(bodyBuf);
      req.end();
    });
  }
  function sanitizeFulfillHeaders(rawHeaders, bodyBuf, isDecoded) {
    const hopByHop = new Set([
      'transfer-encoding', 'connection', 'keep-alive',
      'proxy-authenticate', 'proxy-authorization', 'te', 'trailers', 'upgrade',
    ]);
    const clean = {};
    for (const [k, v] of Object.entries(rawHeaders || {})) {
      const lk = k.toLowerCase();
      if (hopByHop.has(lk)) continue;
      if (isDecoded && (lk === 'content-encoding' || lk === 'content-length')) continue;
      clean[lk] = v;
    }
    if (isDecoded && bodyBuf) {
      clean['content-length'] = String(bodyBuf.length);
    }
    return clean;
  }
  await p.route('**/*', async route => {
    const reqUrl = route.request().url();
    if (!/^https?:\/\//i.test(reqUrl)) {
      if (/^(data|blob|about):/i.test(reqUrl)) return route.continue();
      if (/^file:\/\//i.test(reqUrl)) {
        if (targetIsHttp) return route.abort('blockedbyclient');
        try {
          const fp = fs.realpathSync(decodeURIComponent(new URL(reqUrl).pathname));
          if (targetReal && fp === targetReal) return route.continue();
        } catch (e) {
          return route.abort('blockedbyclient');
        }
        return route.abort('blockedbyclient');
      }
      return route.abort('blockedbyclient');
    }
    try {
      let curUrl = reqUrl;
      let curMethod = route.request().method() || 'GET';
      let curBody = route.request().postDataBuffer() || null;
      let curHeaders = {};
      for (const [k, v] of Object.entries(route.request().headers() || {})) {
        const lk = k.toLowerCase();
        if (lk === 'host' || lk === 'content-length') continue;
        curHeaders[k] = v;
      }
      let hop = 0;
      let respObj = null;
      const reqTimeoutMs = Math.min(Number(spec.timeout_ms) || 10000, 10000);
      while (hop <= 5) {
        const u = new URL(curUrl);
        const check = await validateAndPinHttpUrl(u);
        if (!check.allowed) return route.abort('blockedbyclient');
        if (check.useRouteFetch) {
          const fetchOpts = { url: curUrl, method: curMethod, maxRedirects: 0 };
          const baseHeaders = { ...curHeaders };
          if (curBody && curBody.length > 0) {
            fetchOpts.data = curBody;
          }
          if (u.protocol === 'http:' && check.pinnedIp) {
            const fu = new URL(curUrl);
            fu.hostname = check.pinnedIp.includes(':') ? '[' + check.pinnedIp + ']' : check.pinnedIp;
            fetchOpts.url = fu.toString();
            baseHeaders.host = u.host;
          }
          if (Object.keys(baseHeaders).length > 0) {
            fetchOpts.headers = baseHeaders;
          }
          const rfResp = await route.fetch(fetchOpts);
          const st = rfResp.status();
          const rfBody = (st >= 300 && st < 400) ? Buffer.alloc(0) : await rfResp.body();
          respObj = {
            status: st,
            headers: sanitizeFulfillHeaders(rfResp.headers(), rfBody, true),
            body: rfBody,
          };
        } else {
          respObj = await pinnedNodeFetch(curUrl, curMethod, curHeaders, curBody, check.pinnedIp, reqTimeoutMs);
          respObj.headers = sanitizeFulfillHeaders(respObj.headers, respObj.body, false);
        }
        const st = respObj.status;
        if (st >= 300 && st < 400) {
          const loc = respObj.headers['location'];
          if (!loc) break;
          const nextUrl = new URL(loc, curUrl);
          if (nextUrl.origin !== u.origin) {
            for (const k of Object.keys(curHeaders)) {
              const lk = k.toLowerCase();
              if (lk === 'authorization' || lk === 'cookie' || lk === 'proxy-authorization') {
                delete curHeaders[k];
              }
            }
          }
          if (st !== 307 && st !== 308) {
            curMethod = 'GET';
            curBody = null;
            for (const k of Object.keys(curHeaders)) {
              const lk = k.toLowerCase();
              if (lk === 'content-type' || lk === 'content-length') {
                delete curHeaders[k];
              }
            }
          }
          curUrl = nextUrl.toString();
          hop += 1;
          continue;
        }
        break;
      }
      if (!respObj || (respObj.status >= 300 && respObj.status < 400 && hop > 5)) {
        return route.abort('blockedbyclient');
      }
      return route.fulfill({ status: respObj.status, headers: respObj.headers, body: respObj.body });
    } catch (e) {
      return route.abort('blockedbyclient');
    }
  });
  const url = spec.target_real ? ('file://' + spec.target_real)
      : (spec.target.startsWith('http') || spec.target.startsWith('file://')
      ? spec.target : ('file://' + spec.target));
  let gotoOk = true;
  try {
    await p.goto(url, { waitUntil: 'load', timeout: 15000 });
  } catch (e) {
    gotoOk = false;
    errors.push('goto_failed: ' + e.message.split('\n')[0]);
  }
  if (gotoOk && spec.click_selector && spec.click_times) {
    for (let i = 0; i < spec.click_times; i++) {
      try { await p.click(spec.click_selector, { timeout: 1500 }); }
      catch (e) { errors.push('click_failed: ' + e.message.split('\n')[0]); }
    }
  }
  const textTimeout = Math.min(Number(spec.timeout_ms) || 10000, 10000);
  let textPresent = true, observedText = null;
  if (spec.assert_text) {
    if (!gotoOk) {
      textPresent = false;
    } else {
      try {
        const body = await p.textContent('body', { timeout: textTimeout });
        textPresent = (body || '').includes(spec.assert_text);
      } catch (e) {
        textPresent = false;
      }
    }
  }
  if (gotoOk && spec.expect_text_in) {
    try { observedText = await p.textContent(spec.expect_text_in, { timeout: textTimeout }); }
    catch (e) { observedText = null; }
  }
  let shot = '';
  if (gotoOk && spec.screenshot) {
    shot = spec.screenshot_path;
    try { await p.screenshot({ path: shot }); } catch (e) { shot = ''; }
  }
  const textEquals = spec.expect_text_equals
      ? (observedText === spec.expect_text_equals) : true;
  const noErrs = spec.require_no_console_errors ? (errors.length === 0) : true;
  const shotOk = spec.screenshot ? Boolean(shot) : true;
  const PASS = gotoOk && textPresent && textEquals && noErrs && shotOk;
  console.log(JSON.stringify({
    PASS, observed_text: observedText, text_present: textPresent,
    console_errors: errors, screenshot: shot,
  }));
  await b.close();
  process.exit(PASS ? 0 : 1);
})().catch(e => { console.error('PROBE_FAIL', e.message); process.exit(3); });
"""


def _cleanup_probe_dir(probe_dir: str, *, js_path: str = "", shot_path: str = "") -> None:
    """Remove scratch JS file, empty probe dir, and stale probe dirs (>3600s) while preserving saved PNG screenshots."""
    if js_path and os.path.exists(js_path):
        try:
            os.remove(js_path)
        except OSError as exc:
            logger.debug("cleanup temp js failed: %s", exc)
    if not shot_path or not os.path.exists(shot_path):
        shutil.rmtree(probe_dir, ignore_errors=True)
    try:
        tmp_root = tempfile.gettempdir()
        now_ts = time.time()
        with os.scandir(tmp_root) as it:
            for entry in it:
                if not entry.name.startswith("council-probe-"):
                    continue
                if entry.path == probe_dir:
                    continue
                try:
                    if entry.is_dir(follow_symlinks=False) and (now_ts - entry.stat(follow_symlinks=False).st_mtime) > 3600:
                        shutil.rmtree(entry.path, ignore_errors=True)
                except OSError:
                    continue
    except OSError as exc:
        logger.debug("stale probe directory cleanup skipped: %s", exc)


from . import evidence as _evidence_mod
from .evidence import _resolve_validated_ips

_DEFAULT_PROBE_RESOLVE_VALIDATED_IPS = _resolve_validated_ips


def _probe_resolve_ips(url: str) -> tuple[str, str, list[str]]:
    if _resolve_validated_ips is not _DEFAULT_PROBE_RESOLVE_VALIDATED_IPS:
        return _resolve_validated_ips(url)
    return _evidence_mod._resolve_validated_ips(url)


def _resolve_probe_redirect_chain(url: str, *, timeout: float = 3.0) -> tuple[bool, str, list[tuple[str, str]]]:
    """Pre-flight redirect chain SSRF check (follows up to 5 Location hops with _validate_probe_url)."""
    ok, why = _validate_probe_url(url)
    if not ok:
        return False, why, []
    import urllib.error as _ue
    import urllib.parse as _up
    import urllib.request as _ur
    from .evidence import BlockedURLError, _build_pinned_opener

    class _NoRedir(_ur.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    orig_loopback = _is_explicit_loopback_http(url)
    cur = url
    seen: set[str] = {cur}
    pinned_pairs: list[tuple[str, str]] = []
    for _ in range(5):
        ips: list[str] = []
        _h = ""
        if _is_explicit_loopback_http(cur):
            if not orig_loopback:
                return False, f"cross-origin redirect to loopback blocked: {cur[:200]}", pinned_pairs
            openers = [_ur.build_opener(_ur.ProxyHandler({}), _NoRedir())]
        else:
            try:
                _h, _s, ips = _probe_resolve_ips(cur)
            except (BlockedURLError, ValueError) as exc:
                return False, str(exc), pinned_pairs
            openers = [_build_pinned_opener(ip) for ip in ips]
            if ips:
                pinned_pairs.append((_h, ips[0]))
        last_exc: Exception | None = None
        for idx, opener in enumerate(openers):
            if not _is_explicit_loopback_http(cur) and idx < len(ips):
                if pinned_pairs and pinned_pairs[-1][0] == _h:
                    pinned_pairs[-1] = (_h, ips[idx])
            req = _ur.Request(cur, method="HEAD", headers={"User-Agent": "TheCouncil/probe"})
            try:
                with opener.open(req, timeout=min(timeout, 2.0)):
                    return True, "", pinned_pairs
            except _ue.HTTPError as herr:
                last_exc = None
                if herr.code in (301, 302, 303, 307, 308):
                    loc = herr.headers.get("Location")
                    if not loc:
                        return True, "", pinned_pairs
                    nxt = _up.urljoin(cur, loc)
                    if _is_explicit_loopback_http(nxt) and not orig_loopback:
                        return False, f"cross-origin redirect to loopback blocked: {nxt[:200]}", pinned_pairs
                    ok_n, why_n = _validate_probe_url(nxt)
                    if not ok_n:
                        return False, f"redirected to {nxt[:200]} ({why_n})", pinned_pairs
                    if nxt in seen:
                        return True, "", pinned_pairs
                    seen.add(nxt)
                    cur = nxt
                    break
                if not orig_loopback and herr.code in (405, 501):
                    greq = _ur.Request(cur, method="GET", headers={"User-Agent": "TheCouncil/probe", "Range": "bytes=0-0"})
                    try:
                        with opener.open(greq, timeout=min(timeout, 2.0)):
                            return True, "", pinned_pairs
                    except _ue.HTTPError as gherr:
                        if gherr.code in (301, 302, 303, 307, 308):
                            loc = gherr.headers.get("Location")
                            if not loc:
                                return True, "", pinned_pairs
                            nxt = _up.urljoin(cur, loc)
                            if _is_explicit_loopback_http(nxt) and not orig_loopback:
                                return False, f"cross-origin redirect to loopback blocked: {nxt[:200]}", pinned_pairs
                            ok_n, why_n = _validate_probe_url(nxt)
                            if not ok_n:
                                return False, f"redirected to {nxt[:200]} ({why_n})", pinned_pairs
                            if nxt in seen:
                                return True, "", pinned_pairs
                            seen.add(nxt)
                            cur = nxt
                            break
                        return True, "", pinned_pairs
                    except (_ue.URLError, TimeoutError, ValueError, OSError) as gexc:
                        return False, f"redirect preflight failed: {gexc}", pinned_pairs
                return True, "", pinned_pairs
            except (_ue.URLError, TimeoutError, ValueError, OSError) as exc:
                last_exc = exc
                continue
        if last_exc is not None:
            if not orig_loopback:
                return False, f"redirect preflight failed: {last_exc}", pinned_pairs
            logger.debug("redirect preflight stopped early: %s", last_exc)
            return True, "", pinned_pairs
    return False, "exceeded max redirects (5)", pinned_pairs


def _validate_probe_url_redirects(url: str, *, timeout: float = 3.0) -> tuple[bool, str]:
    ok, why, _pinned = _resolve_probe_redirect_chain(url, timeout=timeout)
    return ok, why


_DEFAULT_VALIDATE_PROBE_URL_REDIRECTS = _validate_probe_url_redirects


def _run_browser(spec: ProbeSpec, *, timeout: float, workdir: str) -> ProbeReceipt:
    """Observe a rendered page. Routes to the best available backend (§3.3): camoufox
    REST shim (anti-detection, preferred) → playwright → mac_safari (macOS background).
    Selenium/camoufox-lib are detected for reporting.
    """
    if not (spec.target or spec.url):
        return ProbeReceipt(BROWSER, ERROR, spec.criterion_id, summary="browser probe missing target", ran_at=_now())
    if isinstance(spec.browser_backend_prefer, str):
        p = spec.browser_backend_prefer.strip().lower()
        prefer = (p, "camofox_shim", "playwright", "mac_safari") if p else None
    elif spec.browser_backend_prefer:
        prefer = tuple(spec.browser_backend_prefer)
    else:
        prefer = None
    backend = browser_backend(prefer=prefer) if prefer is not None else browser_backend()
    bkind = getattr(backend, "kind", "") if backend is not None else ""
    raw_target = str(spec.target or spec.url or "").strip()
    import urllib.parse as _up_rb

    _rb_scheme = (_up_rb.urlsplit(raw_target).scheme or "").lower()
    _needs_playwright = (
        _rb_scheme in {"", "file"}
        or (
            _rb_scheme in {"http", "https"}
            and not _is_explicit_loopback_http(raw_target)
            and os.environ.get("COUNCIL_ALLOW_UNINTERCEPTED_REMOTE_BROWSER", "").strip().lower() not in {"1", "true", "yes"}
        )
    )
    if bkind in {"camofox_shim", "mac_safari"} and _needs_playwright:
        node, pw = _node_bin(), _playwright_index()
        if node and pw and (not prefer or "playwright" in prefer):
            return _run_browser_playwright(spec, node, pw, timeout=timeout, workdir=workdir)
    if bkind == "camofox_shim":
        camo_res = _run_browser_camofox(spec, backend.camofox_url, timeout=timeout, workdir=workdir)
        if camo_res.status != UNAVAILABLE:
            return camo_res
        node, pw = _node_bin(), _playwright_index()
        if node and pw and (not prefer or "playwright" in prefer):
            return _run_browser_playwright(spec, node, pw, timeout=timeout, workdir=workdir)
        return camo_res
    if bkind == "mac_safari":
        driver_hint = getattr(backend, "mac_safari_driver", "") or getattr(backend, "detail", "")
        safari_res = _run_browser_mac_safari(spec, driver_hint, timeout=timeout, workdir=workdir)
        if safari_res.status != UNAVAILABLE:
            return safari_res
        node, pw = _node_bin(), _playwright_index()
        if node and pw and (not prefer or "playwright" in prefer):
            return _run_browser_playwright(spec, node, pw, timeout=timeout, workdir=workdir)
        return safari_res
    node, pw = _node_bin(), _playwright_index()
    if node and pw and (not prefer or "playwright" in prefer):
        return _run_browser_playwright(spec, node, pw, timeout=timeout, workdir=workdir)
    detail = getattr(backend, "detail", "") if backend is not None else ""
    if bkind in {"camoufox_lib", "selenium"}:
        return ProbeReceipt(
            BROWSER,
            UNAVAILABLE,
            spec.criterion_id,
            summary=f"browser backend '{bkind}' is detection-only (use camofox_shim, playwright, or mac_safari)",
            detail=detail,
            ran_at=_now(),
        )
    return ProbeReceipt(BROWSER, UNAVAILABLE, spec.criterion_id,
                        summary="no drivable browser backend (camoufox shim / playwright / mac_safari)",
                        detail=detail, ran_at=_now())


def _run_browser_playwright(spec: ProbeSpec, node: str, pw: str, *, timeout: float, workdir: str) -> ProbeReceipt:
    target = str(spec.target or spec.url or "").strip()
    if not target:
        return ProbeReceipt(BROWSER, ERROR, spec.criterion_id, summary="browser probe missing target", ran_at=_now())
    import urllib.parse as _up_pw

    _pw_target_real = ""
    _pw_workdir_real = os.path.realpath(workdir or os.getcwd())
    _parsed_pw = _up_pw.urlsplit(target)
    _pw_scheme = (_parsed_pw.scheme or "").lower()
    _host_resolver_rules: list[str] = []
    _pinned_hosts: list[str] = []
    _pinned_ip_map: dict[str, str] = {}
    if _pw_scheme in {"http", "https"}:
        if not _parsed_pw.netloc:
            return ProbeReceipt(
                BROWSER,
                ERROR,
                spec.criterion_id,
                summary="browser probe requires http(s) host",
                detail=target[:200],
                ran_at=_now(),
            )
        _pinned_pairs: list[tuple[str, str]] = []
        if _validate_probe_url_redirects is _DEFAULT_VALIDATE_PROBE_URL_REDIRECTS:
            _ok_pw_url, _pw_why, _pinned_pairs = _resolve_probe_redirect_chain(target, timeout=min(timeout, 3.0))
        else:
            _ok_pw_url, _pw_why = _validate_probe_url_redirects(target, timeout=min(timeout, 3.0))
        if not _ok_pw_url:
            return ProbeReceipt(
                BROWSER,
                ERROR,
                spec.criterion_id,
                summary="browser probe blocked by SSRF guard",
                detail=_pw_why[:300],
                ran_at=_now(),
            )
        if _is_explicit_loopback_http(target):
            _lhost = (_parsed_pw.hostname or "").strip().lower()
            if _lhost == "localhost" or _lhost.endswith(".localhost"):
                _host_resolver_rules = [f"MAP {_lhost} 127.0.0.1"]
                _pinned_ip_map[_lhost] = "127.0.0.1"
        else:
            from .evidence import BlockedURLError

            try:
                _seen_hosts: set[str] = set()
                _host_resolver_rules = []
                for _ph, _pip in _pinned_pairs:
                    if _ph and _ph.lower() not in _seen_hosts:
                        _seen_hosts.add(_ph.lower())
                        _pfmt = f"[{_pip}]" if ":" in _pip else _pip
                        _host_resolver_rules.append(f"MAP {_ph} {_pfmt}")
                        _pinned_ip_map[_ph.lower()] = _pip
                _pw_host_low = (_parsed_pw.hostname or "").strip().lower().strip("[]")
                if _pw_host_low not in _pinned_ip_map:
                    _pw_h, _pw_s, _pw_ips = _probe_resolve_ips(target)
                    _pin_ip = next((ip for ip in _pw_ips if ":" not in ip), _pw_ips[0])
                    _pin_fmt = f"[{_pin_ip}]" if ":" in _pin_ip else _pin_ip
                    if _pw_h.lower() not in _seen_hosts:
                        _seen_hosts.add(_pw_h.lower())
                        _host_resolver_rules.append(f"MAP {_pw_h} {_pin_fmt}")
                    _pinned_ip_map[_pw_h.lower()] = _pin_ip
                _pinned_hosts = sorted(_seen_hosts)
            except (BlockedURLError, ValueError) as exc:
                return ProbeReceipt(
                    BROWSER,
                    ERROR,
                    spec.criterion_id,
                    summary="browser probe blocked by SSRF guard",
                    detail=str(exc)[:300],
                    ran_at=_now(),
                )
    elif _pw_scheme in {"", "file"}:
        if _pw_scheme == "file":
            if _parsed_pw.netloc and _parsed_pw.netloc.lower() != "localhost":
                return ProbeReceipt(
                    BROWSER,
                    ERROR,
                    spec.criterion_id,
                    summary="browser probe local path escapes workdir",
                    detail=target[:200],
                    ran_at=_now(),
                )
            raw_local = _up_pw.unquote(_parsed_pw.path or target[7:])
        else:
            raw_local = _up_pw.unquote(target)
        workdir_real = _pw_workdir_real
        target_real = os.path.realpath(os.path.join(workdir_real, raw_local))
        try:
            inside = os.path.commonpath([workdir_real, target_real]) == workdir_real
        except ValueError:
            inside = False
        if not inside:
            return ProbeReceipt(
                BROWSER,
                ERROR,
                spec.criterion_id,
                summary="browser probe local path escapes workdir",
                detail=f"{target_real} outside {workdir_real}"[:300],
                ran_at=_now(),
            )
        _pw_base = os.path.basename(target_real).lower()
        if (
            _pw_base == ".env"
            or _pw_base.startswith(".env.")
            or _pw_base.endswith((".pem", ".key", ".p12", ".pfx"))
            or any(tok in _pw_base for tok in ("secret", "credential", "id_rsa", "id_ed25519"))
        ):
            return ProbeReceipt(
                BROWSER,
                ERROR,
                spec.criterion_id,
                summary="browser probe refused sensitive local file",
                detail=f"sensitive file blocked: {_pw_base}",
                ran_at=_now(),
            )
        _pw_target_real = target_real
    else:
        return ProbeReceipt(
            BROWSER,
            ERROR,
            spec.criterion_id,
            summary="browser probe blocked by SSRF guard",
            detail=f"unsupported URL scheme: {_pw_scheme}"[:300],
            ran_at=_now(),
        )
    probe_dir = tempfile.mkdtemp(prefix="council-probe-")
    js_path = os.path.join(probe_dir, "_probe_browser.js")
    with open(js_path, "w", encoding="utf-8") as fh:
        fh.write(_BROWSER_JS)
    shot_slug = _safe_criterion_slug(spec.criterion_id, "shot")
    shot_path = os.path.join(probe_dir, f"probe_{shot_slug}_{int(datetime.now().timestamp())}.png")
    try:
        _probe_max_bytes = max(0, int(os.environ.get("COUNCIL_PROBE_MAX_BYTES", "0") or 0))
    except (TypeError, ValueError):
        _probe_max_bytes = 0
    payload = {
        "target": target, "target_real": _pw_target_real, "workdir_real": _pw_workdir_real,
        "host_resolver_rules": _host_resolver_rules,
        "pinned_hosts": _pinned_hosts,
        "pinned_ip_map": _pinned_ip_map,
        "timeout_ms": int(min(timeout, 15.0) * 1000),
        "max_response_bytes": _probe_max_bytes,
        "assert_text": spec.assert_text,
        "click_selector": spec.click_selector, "click_times": spec.click_times,
        "expect_text_in": spec.expect_text_in, "expect_text_equals": spec.expect_text_equals,
        "require_no_console_errors": spec.require_no_console_errors,
        "screenshot": spec.screenshot, "screenshot_path": shot_path if spec.screenshot else "",
    }
    saved_shot = ""
    try:
        pw_env = _verification._scrubbed_env(_pw_workdir_real)
        if os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
            pw_env["PLAYWRIGHT_BROWSERS_PATH"] = os.environ["PLAYWRIGHT_BROWSERS_PATH"]
        for _pk in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            pw_env.pop(_pk, None)
        proc = subprocess.run([node, js_path, pw, json.dumps(payload)],
                              capture_output=True, text=True, timeout=timeout, env=pw_env)
        data = {}
        for line in reversed((proc.stdout or "").strip().splitlines()):
            try:
                data = json.loads(line)
                break
            except Exception:  # noqa: BLE001
                continue
        if not data:
            return ProbeReceipt(BROWSER, ERROR, spec.criterion_id,
                                summary="no observation json from browser probe",
                                detail=(proc.stderr or "")[:300], ran_at=_now())
        status = PASS if data.get("PASS") else FAIL
        errs = data.get("console_errors", [])
        parts = []
        if spec.expect_text_equals:
            parts.append(f"observed {spec.expect_text_in}={data.get('observed_text')!r} (want {spec.expect_text_equals!r})")
        if spec.assert_text:
            parts.append(f"text '{spec.assert_text}' present={data.get('text_present')}")
        if errs:
            parts.append(f"{len(errs)} console error(s)")
        saved_shot = data.get("screenshot", "") or ""
        return ProbeReceipt(BROWSER, status, spec.criterion_id,
                            summary="[playwright] " + ("; ".join(parts) or f"browser probe {status}"),
                            detail="\n".join(errs)[:1000],
                            screenshot_path=saved_shot,
                            observed=data, ran_at=_now())
    except subprocess.TimeoutExpired:
        return ProbeReceipt(BROWSER, FAIL, spec.criterion_id,
                            summary=f"browser probe timed out after {timeout}s", ran_at=_now())
    except Exception as exc:  # noqa: BLE001
        return ProbeReceipt(BROWSER, ERROR, spec.criterion_id, summary="browser probe error",
                            detail=str(exc)[:300], ran_at=_now())
    finally:
        _cleanup_probe_dir(probe_dir, js_path=js_path, shot_path=saved_shot)


def _run_browser_mac_safari(spec: ProbeSpec, driver_hint: str, *, timeout: float, workdir: str) -> ProbeReceipt:
    """Drive Safari via mac_safari module/CLI or osascript on macOS (background-first, never launches Safari)."""
    if sys.platform != "darwin" and not driver_hint:
        return ProbeReceipt(BROWSER, UNAVAILABLE, spec.criterion_id,
                            summary="mac_safari probe unavailable on non-macOS host", ran_at=_now())
    osascript = driver_hint if (driver_hint and os.path.basename(driver_hint) == "osascript") else (
        shutil.which("osascript") or ("/usr/bin/osascript" if os.path.exists("/usr/bin/osascript") else "")
    )
    if not osascript:
        return ProbeReceipt(BROWSER, UNAVAILABLE, spec.criterion_id,
                            summary="mac_safari osascript driver unavailable",
                            detail="osascript not found", ran_at=_now())
    safari_target = str(spec.target or spec.url or "").strip()
    if not safari_target:
        return ProbeReceipt(BROWSER, ERROR, spec.criterion_id, summary="mac_safari probe missing target url", ran_at=_now())
    import urllib.parse as _up_safari

    _parsed_safari = _up_safari.urlsplit(safari_target)
    if _parsed_safari.scheme.lower() not in {"http", "https"} or not _parsed_safari.netloc:
        return ProbeReceipt(
            BROWSER,
            ERROR,
            spec.criterion_id,
            summary="mac_safari probe requires http(s) URL",
            detail=safari_target[:200],
            ran_at=_now(),
        )
    _ok_safari_url, _safari_why = _validate_probe_url_redirects(safari_target, timeout=timeout)
    if not _ok_safari_url:
        return ProbeReceipt(
            BROWSER,
            ERROR,
            spec.criterion_id,
            summary="browser probe blocked by SSRF guard",
            detail=_safari_why[:300],
            ran_at=_now(),
        )
    if (
        not _is_explicit_loopback_http(safari_target)
        and os.environ.get("COUNCIL_ALLOW_UNINTERCEPTED_REMOTE_BROWSER", "").strip().lower() not in {"1", "true", "yes"}
    ):
        return ProbeReceipt(
            BROWSER,
            ERROR,
            spec.criterion_id,
            summary="browser probe blocked by SSRF guard",
            detail="non-loopback target requires Playwright route interception (set COUNCIL_ALLOW_UNINTERCEPTED_REMOTE_BROWSER=1 to override)",
            ran_at=_now(),
        )
    try:
        running = subprocess.run(
            [osascript, "-e", 'tell application "System Events" to (name of processes) contains "Safari"'],
            capture_output=True, text=True, timeout=min(timeout, 10),
        )
        if running.returncode != 0 or "true" not in (running.stdout or "").strip().lower():
            return ProbeReceipt(BROWSER, UNAVAILABLE, spec.criterion_id,
                                summary="mac_safari: Safari is not running (background-first policy prevents launching Safari)",
                                detail=(running.stderr or running.stdout or "")[:300], ran_at=_now())
        nonce = uuid.uuid4().hex[:12]
        err_delim = f"__ERR_{nonce}__"
        sel_delim = f"__SEL_{nonce}__"
        url_delim = f"__URL_{nonce}__"
        sel_missing = f"__SEL_MISSING_{nonce}__"
        click_missing = f"__CLICK_MISSING_{nonce}__"
        no_win = f"__NO_WINDOW_{nonce}__"
        safe_url = json.dumps(safari_target)
        js_checks = [
            'document.body && document.body.innerText ? document.body.innerText : ""',
            'window.__councilErrs ? JSON.stringify(window.__councilErrs) : "[]"',
        ]
        if spec.expect_text_in:
            js_checks.append(
                f'(function(){{var el=document.querySelector({json.dumps(spec.expect_text_in)});'
                f'return el ? (el.textContent || "") : {json.dumps(sel_missing)};}})()'
            )
        click_lines: list[str] = []
        if spec.click_selector and spec.click_times > 0:
            click_js = (
                f'(function(){{var el=document.querySelector({json.dumps(spec.click_selector)});'
                f'if(!el)return {json.dumps(click_missing)};el.click();return "ok";}})()'
            )
            for _ in range(max(1, spec.click_times)):
                click_lines.append(
                    f'  if (do JavaScript {json.dumps(click_js)} in targetTab) is {json.dumps(click_missing)} then return {json.dumps(click_missing)}'
                )
        err_hook_js = (
            "(function(){if(!window.__councilHooked){window.__councilHooked=true;window.__councilErrs=[];"
            "window.addEventListener('error',function(e){window.__councilErrs.push(String(e.message||'error'));});"
            "var origErr=console.error;console.error=function(){window.__councilErrs.push([].slice.call(arguments).join(' '));"
            "if(origErr)origErr.apply(console,arguments);};}})()"
        )
        script = "\n".join([
            'tell application "Safari"',
            f'  set u to {safe_url}',
            f'  if (count of windows) = 0 then return {json.dumps(no_win)}',
            '  set targetTab to current tab of front window',
            '  set URL of targetTab to u',
            '  repeat 15 times',
            '    if (do JavaScript "document.readyState" in targetTab) is "complete" then exit repeat',
            '    delay 0.2',
            '  end repeat',
            f'  do JavaScript {json.dumps(err_hook_js)} in targetTab',
            *click_lines,
            f'  set bodyText to do JavaScript {json.dumps(js_checks[0])} in targetTab',
            f'  set errsText to do JavaScript {json.dumps(js_checks[1])} in targetTab',
            (f'  set selText to do JavaScript {json.dumps(js_checks[2])} in targetTab'
             if len(js_checks) > 2 else '  set selText to ""'),
            '  set finalUrl to URL of targetTab',
            f'  return bodyText & "\\n{err_delim}\\n" & errsText & "\\n{sel_delim}\\n" & selText & "\\n{url_delim}\\n" & finalUrl',
            'end tell',
        ])
        proc = subprocess.run([osascript, "-e", script], capture_output=True, text=True, timeout=timeout)
        if proc.returncode != 0:
            return ProbeReceipt(BROWSER, FAIL, spec.criterion_id,
                                summary="mac_safari AppleScript execution failed",
                                detail=(proc.stderr or "")[:300], ran_at=_now())
        out = proc.stdout or ""
        if out.strip() == no_win:
            return ProbeReceipt(BROWSER, UNAVAILABLE, spec.criterion_id,
                                summary="mac_safari: Safari has no open window", ran_at=_now())
        if out.strip() == click_missing:
            return ProbeReceipt(
                BROWSER,
                FAIL,
                spec.criterion_id,
                summary=f"mac_safari click_selector not found: {spec.click_selector}",
                ran_at=_now(),
            )
        main_part, has_url_delim, final_url_raw = out.partition(f"\n{url_delim}\n")
        if has_url_delim and final_url_raw.strip():
            _fin_url_s = final_url_raw.strip()
            if not _is_explicit_loopback_http(safari_target) and _is_explicit_loopback_http(_fin_url_s):
                return ProbeReceipt(
                    BROWSER,
                    ERROR,
                    spec.criterion_id,
                    summary="browser probe blocked by SSRF guard",
                    detail=f"cross-origin redirect to loopback blocked: {_fin_url_s[:200]}",
                    ran_at=_now(),
                )
            _ok_fin, _fin_why = _validate_probe_url(_fin_url_s)
            if not _ok_fin:
                return ProbeReceipt(
                    BROWSER,
                    ERROR,
                    spec.criterion_id,
                    summary="browser probe blocked by SSRF guard",
                    detail=_fin_why[:300],
                    ran_at=_now(),
                )
        body_part, _, rest_part = main_part.partition(f"\n{err_delim}\n")
        if f"\n{sel_delim}\n" in rest_part:
            errs_raw, _, sel_text = rest_part.partition(f"\n{sel_delim}\n")
        else:
            body_part, _, sel_text = main_part.partition(f"\n{sel_delim}\n")
            errs_raw = "[]"
        body_text = body_part
        try:
            console_errs = json.loads(errs_raw.strip() or "[]")
            if not isinstance(console_errs, list):
                console_errs = []
        except Exception:
            console_errs = []
        if spec.expect_text_in and sel_text.strip() == sel_missing:
            return ProbeReceipt(
                BROWSER,
                FAIL,
                spec.criterion_id,
                summary=f"mac_safari expect_text_in selector missing: {spec.expect_text_in}",
                detail=body_text[:1000],
                ran_at=_now(),
            )
        text_present = (spec.assert_text in body_text) if spec.assert_text else True
        actual_text = sel_text.strip() if spec.expect_text_in else body_text.strip()
        text_equals = (spec.expect_text_equals == actual_text) if spec.expect_text_equals else True
        no_errs = (len(console_errs) == 0) if spec.require_no_console_errors else True
        status = PASS if (text_present and text_equals and no_errs) else FAIL
        parts = []
        if spec.assert_text:
            parts.append(f"text '{spec.assert_text}' present={text_present}")
        if spec.expect_text_equals:
            parts.append(f"observed={actual_text!r}")
        if spec.require_no_console_errors and console_errs:
            parts.append(f"console_errors={len(console_errs)}")

        saved_shot = ""
        probe_dir = ""
        if spec.screenshot:
            if shutil.which("screencapture"):
                probe_dir = tempfile.mkdtemp(prefix="council-probe-")
                shot_slug = _safe_criterion_slug(spec.criterion_id, "shot")
                shot_path = os.path.join(probe_dir, f"safari_{shot_slug}_{int(datetime.now().timestamp())}.png")
                sc = subprocess.run(["screencapture", "-x", shot_path], capture_output=True, timeout=min(timeout, 15))
                if sc.returncode == 0 and os.path.isfile(shot_path) and os.path.getsize(shot_path) > 0:
                    saved_shot = shot_path
                _cleanup_probe_dir(probe_dir, shot_path=saved_shot)
            if not saved_shot:
                return ProbeReceipt(BROWSER, UNAVAILABLE, spec.criterion_id,
                                    summary="mac_safari: screenshot requested but screencapture produced no image",
                                    ran_at=_now())
        return ProbeReceipt(BROWSER, status, spec.criterion_id,
                            summary="[mac_safari] " + ("; ".join(parts) or f"browser probe {status}"),
                            detail=body_text[:1000],
                            screenshot_path=saved_shot,
                            observed={"backend": "mac_safari", "text_present": text_present, "observed_text": actual_text, "console_errors": console_errs[:5]},
                            ran_at=_now())
    except subprocess.TimeoutExpired:
        return ProbeReceipt(BROWSER, FAIL, spec.criterion_id,
                            summary=f"mac_safari timed out after {timeout}s", ran_at=_now())
    except Exception as exc:
        return ProbeReceipt(BROWSER, ERROR, spec.criterion_id, summary="mac_safari probe error",
                            detail=str(exc)[:300], ran_at=_now())


def _run_browser_camofox(spec: ProbeSpec, base_url: str, *, timeout: float, workdir: str) -> ProbeReceipt:
    """Drive the camoufox REST shim (anti-detection) to observe a rendered page.

    Uses the shim's documented contract (mirrors tools/browser_camofox.py): create a tab
    (POST /tabs), navigate (POST /tabs/{id}/navigate), read the accessibility/DOM snapshot
    (GET /tabs/{id}/snapshot), and capture a screenshot (GET /tabs/{id}/screenshot, binary
    PNG). Returns the SAME ProbeReceipt shape as the playwright path so the selector and
    Council are backend-agnostic. Console-error capture is best-effort (the snapshot
    carries page state; the shim does not expose a console stream uniformly), so an
    assert_text / expect_text check is the primary signal here.

    Note on SSRF / host pinning: Camofox's inner browser process proxy/DNS settings
    cannot be overridden per-request over the REST shim, which is why ``_run_browser``
    routes non-loopback ``http(s)`` targets to Playwright unless
    ``COUNCIL_ALLOW_UNINTERCEPTED_REMOTE_BROWSER=1`` is explicitly configured.
    """
    try:
        import urllib.request
    except Exception as exc:  # noqa: BLE001
        return ProbeReceipt(BROWSER, UNAVAILABLE, spec.criterion_id,
                            summary="urllib unavailable for camoufox driver", detail=str(exc)[:200], ran_at=_now())

    user_id = "autopilot-probe"

    def _req(method: str, path: str, body: Optional[dict] = None, raw: bool = False):
        url = f"{base_url}{path}"
        data = json.dumps(body).encode() if body is not None else None
        headers = {"User-Agent": "TheCouncil/probe"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:  # nosec - operator-configured shim
            payload = resp.read()
            return payload if raw else json.loads(payload.decode("utf-8", "replace") or "{}")

    probe_dir = tempfile.mkdtemp(prefix="council-probe-")
    saved_shot = ""
    tab_id: Optional[str] = None
    try:
        camo_target = str(spec.target or spec.url or "").strip()
        if not camo_target:
            return ProbeReceipt(BROWSER, ERROR, spec.criterion_id, summary="camofox probe missing target url", ran_at=_now())
        import urllib.parse as _up_camo

        _parsed_camo = _up_camo.urlsplit(camo_target)
        if _parsed_camo.scheme.lower() not in {"http", "https"} or not _parsed_camo.netloc:
            return ProbeReceipt(
                BROWSER,
                ERROR,
                spec.criterion_id,
                summary="camofox probe requires http(s) URL",
                detail=camo_target[:200],
                ran_at=_now(),
            )
        _ok_camo_url, _camo_why = _validate_probe_url_redirects(camo_target, timeout=timeout)
        if not _ok_camo_url:
            return ProbeReceipt(
                BROWSER,
                ERROR,
                spec.criterion_id,
                summary="browser probe blocked by SSRF guard",
                detail=_camo_why[:300],
                ran_at=_now(),
            )
        if (
            not _is_explicit_loopback_http(camo_target)
            and os.environ.get("COUNCIL_ALLOW_UNINTERCEPTED_REMOTE_BROWSER", "").strip().lower() not in {"1", "true", "yes"}
        ):
            return ProbeReceipt(
                BROWSER,
                ERROR,
                spec.criterion_id,
                summary="browser probe blocked by SSRF guard",
                detail="non-loopback target requires Playwright route interception (set COUNCIL_ALLOW_UNINTERCEPTED_REMOTE_BROWSER=1 to override)",
                ran_at=_now(),
            )
        tab = _req("POST", "/tabs", {"userId": user_id})
        tab_id = tab.get("tabId") or tab.get("tab_id") or tab.get("id")
        if not tab_id:
            return ProbeReceipt(BROWSER, ERROR, spec.criterion_id,
                                summary="camoufox: could not open a tab", detail=str(tab)[:200], ran_at=_now())
        _req("POST", f"/tabs/{tab_id}/navigate", {"userId": user_id, "url": camo_target})
        # optional clicks by selector
        for _ in range(max(0, spec.click_times)):
            if not spec.click_selector:
                break
            try:
                _req("POST", f"/tabs/{tab_id}/click", {"userId": user_id, "selector": spec.click_selector})
            except (OSError, ValueError, RuntimeError) as exc:
                return ProbeReceipt(
                    BROWSER,
                    FAIL,
                    spec.criterion_id,
                    summary=f"camofox click_selector failed: {spec.click_selector}",
                    detail=str(exc)[:300],
                    ran_at=_now(),
                )
        snap = _req("GET", f"/tabs/{tab_id}/snapshot?userId={user_id}")
        if isinstance(snap, dict):
            fin_url = str(snap.get("url") or snap.get("finalUrl") or snap.get("currentUrl") or "").strip()
            if fin_url:
                if not _is_explicit_loopback_http(camo_target) and _is_explicit_loopback_http(fin_url):
                    return ProbeReceipt(
                        BROWSER,
                        ERROR,
                        spec.criterion_id,
                        summary="browser probe blocked by SSRF guard",
                        detail=f"cross-origin redirect to loopback blocked: {fin_url[:200]}",
                        ran_at=_now(),
                    )
                _ok_fin, _fin_why = _validate_probe_url(fin_url)
                if not _ok_fin:
                    return ProbeReceipt(
                        BROWSER,
                        ERROR,
                        spec.criterion_id,
                        summary="browser probe blocked by SSRF guard",
                        detail=_fin_why[:300],
                        ran_at=_now(),
                    )
        console_errs = []
        if isinstance(snap, dict):
            raw_errs = snap.get("consoleErrors") or snap.get("console_errors") or []
            if isinstance(raw_errs, list):
                console_errs = [str(e) for e in raw_errs if e]
        if spec.require_no_console_errors and console_errs:
            return ProbeReceipt(
                BROWSER,
                FAIL,
                spec.criterion_id,
                summary=f"camofox observed {len(console_errs)} console error(s)",
                observed={"backend": "camofox", "console_errors": console_errs[:10]},
                detail="; ".join(console_errs[:5])[:300],
                ran_at=_now(),
            )
        snapshot_text = snap.get("snapshot", "") if isinstance(snap, dict) else str(snap)
        # screenshot (binary PNG)
        shot_path = ""
        if spec.screenshot:
            try:
                png = _req("GET", f"/tabs/{tab_id}/screenshot?userId={user_id}", raw=True)
                if not isinstance(png, (bytes, bytearray)) or len(png) == 0:
                    raise ValueError("camoufox returned empty screenshot payload")
                shot_slug = _safe_criterion_slug(spec.criterion_id, "shot")
                shot_path = os.path.join(probe_dir, f"probe_{shot_slug}_{int(datetime.now().timestamp())}.png")
                with open(shot_path, "wb") as fh:
                    fh.write(png)
                saved_shot = shot_path
            except Exception as exc:
                logger.warning("camoufox screenshot failed: %s", exc)
                shot_path = ""
        if spec.screenshot and not shot_path:
            return ProbeReceipt(
                BROWSER, UNAVAILABLE, spec.criterion_id,
                summary="[camoufox] requested screenshot capture failed",
                detail="screenshot=True was requested but screenshot capture failed",
                observed={"backend": "camoufox_shim", "screenshot_ok": False},
                ran_at=_now(),
            )
        # evaluate assertions against the rendered snapshot text
        text_present = (spec.assert_text in snapshot_text) if spec.assert_text else True
        raw_selectors = snap.get("selectors") if isinstance(snap, dict) else None
        selectors_map: dict[str, Any] = raw_selectors if isinstance(raw_selectors, dict) else {}
        if spec.expect_text_in and spec.expect_text_equals:
            if spec.expect_text_in in selectors_map:
                text_equals = str(selectors_map[spec.expect_text_in]).strip() == spec.expect_text_equals
            elif selectors_map:
                text_equals = False
            else:
                text_equals = (
                    snapshot_text.strip() == spec.expect_text_equals
                    or re.search(rf"(?<![\w.-]){re.escape(spec.expect_text_equals)}(?![\w.-])", snapshot_text) is not None
                )
        elif spec.expect_text_equals:
            text_equals = snapshot_text.strip() == spec.expect_text_equals
        elif spec.expect_text_in:
            text_equals = (
                spec.expect_text_in in selectors_map
                or spec.expect_text_in in snapshot_text
                or spec.expect_text_in.lstrip("#.") in snapshot_text
            )
        else:
            text_equals = True
        status = PASS if (text_present and text_equals) else FAIL
        parts = []
        if spec.assert_text:
            parts.append(f"text '{spec.assert_text}' present={text_present}")
        if spec.expect_text_equals:
            parts.append(f"expect {spec.expect_text_equals!r} present={text_equals}")
        return ProbeReceipt(BROWSER, status, spec.criterion_id,
                            summary="[camoufox] " + ("; ".join(parts) or f"browser probe {status}"),
                            detail=snapshot_text[:1000],
                            screenshot_path=shot_path,
                            observed={"backend": "camofox_shim", "text_present": text_present},
                            ran_at=_now())
    except Exception as exc:  # noqa: BLE001 — shim unreachable mid-run → downgrade, never crash
        return ProbeReceipt(BROWSER, UNAVAILABLE, spec.criterion_id,
                            summary="camoufox shim error during observation",
                            detail=str(exc)[:300], ran_at=_now())
    finally:
        if tab_id:
            try:
                _req("DELETE", f"/tabs/{tab_id}?userId={user_id}")
            except (OSError, urllib.error.URLError, ValueError) as exc:
                logger.debug("camofox tab cleanup failed: %s", exc)
        _cleanup_probe_dir(probe_dir, shot_path=saved_shot)


# --------------------------------------------------------------------------- #
# http probe — SSRF-guarded fetch + status/body assertion                       #
# --------------------------------------------------------------------------- #
def _is_explicit_loopback_http(url: str) -> bool:
    """Allow explicit localhost / loopback IP literals for local dev-server probes."""
    import ipaddress
    import urllib.parse

    parsed = urllib.parse.urlparse(url)
    if (parsed.scheme or "").lower() not in ("http", "https"):
        return False
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_probe_url(url: str) -> tuple[bool, str]:
    """Fail-closed SSRF guard for http(s) probe URLs (explicit loopback permitted)."""
    try:
        from .evidence import BlockedURLError, _validate_url
    except ImportError as exc:
        return False, f"SSRF validator unavailable: {exc}"
    if _is_explicit_loopback_http(url):
        return True, ""
    try:
        _validate_url(url)
    except (BlockedURLError, ValueError) as exc:
        return False, str(exc)
    return True, ""


def _run_http(spec: ProbeSpec, *, timeout: float) -> ProbeReceipt:
    url = spec.url or spec.target
    if not url:
        return ProbeReceipt(HTTP, ERROR, spec.criterion_id, summary="http probe missing url", ran_at=_now())
    # reuse the council evidence SSRF guard (fail-closed if unavailable; allow explicit loopback dev-server)
    try:
        from .evidence import BlockedURLError, _build_pinned_opener
    except ImportError as exc:
        return ProbeReceipt(
            HTTP,
            ERROR,
            spec.criterion_id,
            summary="http probe SSRF validator unavailable",
            detail=str(exc)[:300],
            ran_at=_now(),
        )
    import urllib.error
    import urllib.parse

    orig_loopback = _is_explicit_loopback_http(url)
    pinned_ips: list[str] | None = None
    if not orig_loopback:
        try:
            _h, _s, ips = _probe_resolve_ips(url)
            pinned_ips = ips
        except (BlockedURLError, ValueError) as exc:
            return ProbeReceipt(HTTP, ERROR, spec.criterion_id,
                                summary="http probe blocked by SSRF guard", detail=str(exc)[:300], ran_at=_now())

    class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    cur_url = url
    max_redirects = 5
    try:
        for _hop in range(max_redirects + 1):
            openers = (
                [_build_pinned_opener(ip) for ip in pinned_ips]
                if pinned_ips
                else [urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())]
            )
            req = urllib.request.Request(cur_url, headers={"User-Agent": "TheCouncil/probe"})
            status_code = 0
            body = ""
            redirected_next: str | None = None
            last_hop_exc: Exception | None = None
            for opener in openers:
                try:
                    with opener.open(req, timeout=timeout) as resp:  # nosec - guarded above & per hop
                        status_code = resp.status
                        body = resp.read(200_000).decode("utf-8", "replace")
                    last_hop_exc = None
                    break
                except urllib.error.HTTPError as herr:
                    last_hop_exc = None
                    if herr.code in {301, 302, 303, 307, 308}:
                        loc = herr.headers.get("Location") if herr.headers else ""
                        if not loc:
                            status_code = herr.code
                            body = ""
                            break
                        if _hop >= max_redirects:
                            return ProbeReceipt(HTTP, FAIL, spec.criterion_id,
                                                summary=f"GET {url} exceeded max redirects ({max_redirects})", ran_at=_now())
                        next_url = urllib.parse.urljoin(cur_url, loc)
                        next_parsed = urllib.parse.urlsplit(next_url)
                        if next_parsed.scheme.lower() not in {"http", "https"} or not next_parsed.netloc:
                            return ProbeReceipt(HTTP, ERROR, spec.criterion_id,
                                                summary="http probe redirect blocked by scheme guard",
                                                detail=f"redirected to {next_url[:200]}", ran_at=_now())
                        if orig_loopback and _is_explicit_loopback_http(next_url):
                            pinned_ips = None
                        else:
                            try:
                                _h, _s, ips = _probe_resolve_ips(next_url)
                                pinned_ips = ips
                            except (BlockedURLError, ValueError) as exc:
                                return ProbeReceipt(HTTP, ERROR, spec.criterion_id,
                                                    summary="http probe redirect blocked by SSRF guard",
                                                    detail=str(exc)[:300], ran_at=_now())
                        redirected_next = next_url
                        break
                    status_code = herr.code
                    body = herr.read(200_000).decode("utf-8", "replace") if herr.fp else ""
                    break
                except (urllib.error.URLError, OSError, TimeoutError) as exc:
                    last_hop_exc = exc
                    continue
            if last_hop_exc is not None:
                raise last_hop_exc
            if redirected_next is not None:
                cur_url = redirected_next
                continue
            break
        status_ok = status_code == spec.expect_status
        body_ok = (spec.expect_body_contains in body) if spec.expect_body_contains else True
        status = PASS if (status_ok and body_ok) else FAIL
        return ProbeReceipt(HTTP, status, spec.criterion_id,
                            summary=f"GET {cur_url} → {status_code} (want {spec.expect_status})",
                            observed={"status": status_code, "final_url": cur_url}, ran_at=_now())
    except Exception as exc:  # noqa: BLE001
        return ProbeReceipt(HTTP, FAIL, spec.criterion_id,
                            summary=f"GET {url} failed", detail=str(exc)[:300], ran_at=_now())


# --------------------------------------------------------------------------- #
# artifact probe — filesystem assertions                                        #
# --------------------------------------------------------------------------- #
def _run_artifact(spec: ProbeSpec, *, workdir: str) -> ProbeReceipt:
    if not spec.path:
        return ProbeReceipt(ARTIFACT, ERROR, spec.criterion_id, summary="artifact probe missing path", ran_at=_now())
    real_wd = os.path.realpath(workdir or os.getcwd())
    path = spec.path if os.path.isabs(spec.path) else os.path.join(real_wd, spec.path)
    real_path = os.path.realpath(path)
    try:
        within_wd = os.path.commonpath([real_wd, real_path]) == real_wd
    except ValueError:
        within_wd = False
    if not within_wd:
        return ProbeReceipt(
            ARTIFACT,
            ERROR,
            spec.criterion_id,
            summary="artifact probe path escapes workdir",
            detail=f"{spec.path} resolved outside {real_wd}"[:300],
            ran_at=_now(),
        )
    try:
        exists = os.path.exists(path)
        if spec.must_exist and not exists:
            return ProbeReceipt(ARTIFACT, FAIL, spec.criterion_id,
                                summary=f"{spec.path} does not exist", ran_at=_now())
        content = ""
        if exists and os.path.isfile(path):
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read(200_000)
        if spec.must_be_nonempty and not content.strip():
            return ProbeReceipt(ARTIFACT, FAIL, spec.criterion_id,
                                summary=f"{spec.path} is empty", ran_at=_now())
        if spec.must_contain and spec.must_contain not in content:
            return ProbeReceipt(ARTIFACT, FAIL, spec.criterion_id,
                                summary=f"{spec.path} missing required content", ran_at=_now())
        return ProbeReceipt(ARTIFACT, PASS, spec.criterion_id,
                            summary=f"{spec.path} satisfies artifact assertions", ran_at=_now())
    except Exception as exc:  # noqa: BLE001
        return ProbeReceipt(ARTIFACT, ERROR, spec.criterion_id, summary="artifact probe error",
                            detail=str(exc)[:300], ran_at=_now())


# --------------------------------------------------------------------------- #
# cmx_provenance probe — does the verbatim record support the claim? (§3.4)      #
# --------------------------------------------------------------------------- #
def _run_cmx_provenance(spec: ProbeSpec) -> ProbeReceipt:
    """Falsify a claim against the verbatim record via the cmx→lcm→state ladder.

    The strongest bypass move ("a subagent confirmed it") is unfalsifiable PROSE to a
    text-only judge, but a database lookup here: an evidence-role row must actually
    contain the claim. No row ⇒ FAIL (the gate does not pass on prose). No ladder rung
    reachable ⇒ UNOBSERVABLE → downgrade.
    """
    if not spec.evidence_terms:
        return ProbeReceipt(CMX_PROVENANCE, ERROR, spec.criterion_id,
                            summary="cmx_provenance probe missing evidence_terms", ran_at=_now())
    try:
        from . import provenance as _prov
    except Exception as exc:  # noqa: BLE001
        return ProbeReceipt(CMX_PROVENANCE, UNAVAILABLE, spec.criterion_id,
                            summary="provenance backend unimportable", detail=str(exc)[:200], ran_at=_now())
    res = _prov.supports_claim(
        spec.evidence_terms,
        session_id=spec.provenance_session_id,
        transcript_path=spec.transcript_path,
    )
    if not res.reachable:
        return ProbeReceipt(CMX_PROVENANCE, UNOBSERVABLE_STATUS, spec.criterion_id,
                            summary="no verbatim store reachable (cmx/lcm/state all absent)",
                            detail="provenance ladder empty → downgrade to text judgment",
                            observed={"backends_tried": res.backends_tried}, ran_at=_now())
    if res.supported:
        return ProbeReceipt(CMX_PROVENANCE, PASS, spec.criterion_id,
                            summary=f"claim supported by {res.backend} record "
                                    f"(role={res.matched_role})",
                            detail=res.matched_excerpt,
                            observed={"backend": res.backend, "role": res.matched_role,
                                      "rows_searched": res.rows_searched}, ran_at=_now())
    return ProbeReceipt(CMX_PROVENANCE, FAIL, spec.criterion_id,
                        summary=f"NO evidence-role row in {res.backend} record supports the "
                                f"claim — unsupported by the verbatim record",
                        detail=f"searched terms={spec.evidence_terms!r} across "
                               f"{res.backends_tried} ({res.rows_searched} evidence rows)",
                        observed={"backend": res.backend, "rows_searched": res.rows_searched},
                        ran_at=_now())


# --------------------------------------------------------------------------- #
# media/document backends — registration hook + CLI fallbacks                   #
# --------------------------------------------------------------------------- #
# The engine layer cannot import the agent's ``vision_analyze`` / transcribe tools
# directly (wrong process boundary), so production REGISTERS them here. When a real
# vision backend is registered, image/document/video STRUCTURE+APPEARANCE probes use
# it (invariant: OCR is insufficient for structure — §3.2). When none is registered,
# the probe degrades to a CLI fallback (tesseract OCR / pdftotext / ffprobe) and SAYS
# SO, or returns UNOBSERVABLE when only true vision would be accurate.
_VISION_BACKEND = None       # callable(image_path, question) -> str (the vision answer)
_TRANSCRIBE_BACKEND = None   # callable(audio_path) -> str (the transcript)


def register_vision_backend(fn) -> None:
    """Production wires the agent's vision tool in here (callable(path, question)->str)."""
    global _VISION_BACKEND
    _VISION_BACKEND = fn


def register_transcribe_backend(fn) -> None:
    """Production wires a transcribe tool in here (callable(path)->str)."""
    global _TRANSCRIBE_BACKEND
    _TRANSCRIBE_BACKEND = fn


def _ocr_text(image_path: str, *, timeout: float = 30) -> Optional[str]:
    """Cheap OCR pre-pass via the tesseract CLI. Returns None if unavailable."""
    if not shutil.which("tesseract"):
        return None
    try:
        proc = subprocess.run(["tesseract", image_path, "stdout"],
                              capture_output=True, text=True, timeout=timeout)
        return proc.stdout if proc.returncode == 0 else None
    except Exception:  # noqa: BLE001
        return None


def _hermes_transcribe(audio_path: str) -> Optional[tuple]:
    """Transcribe via Hermes' OWN native STT pipeline — no model download, no
    re-integration. Delegates to ``tools.transcription_tools.transcribe_audio``, which
    honors the user's configured ``stt.provider`` (local/groq/openai/mistral/xai/
    local_command; ``local``/``local_command`` can wrap whisper.cpp via config on this
    no-GPU host). Returns (transcript, provider) or None when STT is unavailable/disabled
    (→ the caller degrades to ffprobe/unavailable). Never raises."""
    try:
        from tools.transcription_tools import transcribe_audio
    except Exception:  # noqa: BLE001 — tool tree not importable in some test envs
        return None
    try:
        res = transcribe_audio(audio_path)
    except Exception as exc:  # noqa: BLE001
        logger.debug("autopilot: hermes transcribe_audio failed (%s)", exc)
        return None
    if isinstance(res, dict) and res.get("success") and res.get("transcript"):
        return (str(res["transcript"]), f"hermes:{res.get('provider', 'stt')}")
    return None


def _hermes_vision(image_path: str, question: str) -> Optional[str]:
    """Observe an image via Hermes' OWN native vision tool — no re-integration, uses the
    user's configured auxiliary vision model. Delegates to ``tools.vision_tools``'s native
    analyzer (async), bridged to sync. Returns the vision answer or None when unavailable
    (→ caller falls back to OCR). Never raises."""
    try:
        from tools.vision_tools import _vision_analyze_native
    except Exception:  # noqa: BLE001 — tool tree not importable in some test envs
        return None
    try:
        import asyncio

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            res = asyncio.run(_vision_analyze_native(image_path, question))
        else:
            # already inside a loop (rare for the engine layer): use a fresh loop in a thread
            import concurrent.futures

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
                res = ex.submit(lambda: asyncio.run(_vision_analyze_native(image_path, question))).result()
        if isinstance(res, dict):
            return str(res.get("description") or res.get("analysis") or res.get("text") or "") or None
        return str(res) if res else None
    except Exception as exc:  # noqa: BLE001
        logger.debug("autopilot: hermes vision failed (%s)", exc)
        return None


def _vision_observe(image_path: str, question: str, *, timeout: float) -> tuple[str, str]:
    """Return (answer, source) observing an image. Backend order: a registered agent-vision
    backend → Hermes' native vision tool (user's configured aux vision model) → OCR text
    (source='ocr', a WEAKER observation that cannot judge structure, §3.2)."""
    if callable(_VISION_BACKEND):
        try:
            return (str(_VISION_BACKEND(image_path, question) or ""), "vision")
        except Exception as exc:  # noqa: BLE001
            logger.debug("autopilot: vision backend failed (%s); trying hermes vision", exc)
    hv = _hermes_vision(image_path, question)
    if hv:
        return (hv, "vision")
    ocr = _ocr_text(image_path, timeout=timeout)
    if ocr is not None:
        return (ocr, "ocr")
    return ("", "none")


def _run_image(spec: ProbeSpec, *, timeout: float, workdir: str = "", allow_probe_tmp: bool = False) -> ProbeReceipt:
    """Observe an image's true content. Agent vision is required for structure/appearance;
    OCR is only a degraded fallback (§3.2)."""
    raw_img = spec.media_path or spec.path or spec.target
    if not raw_img:
        return ProbeReceipt(IMAGE, ERROR, spec.criterion_id,
                            summary=f"image not found: {raw_img}", ran_at=_now())
    ok_img, img = _confine_to_workdir(raw_img, workdir, allow_probe_tmp=allow_probe_tmp)
    if not ok_img:
        return ProbeReceipt(IMAGE, ERROR, spec.criterion_id,
                            summary="image probe path escapes workdir", detail=img[:300], ran_at=_now())
    if not os.path.exists(img):
        return ProbeReceipt(IMAGE, ERROR, spec.criterion_id,
                            summary=f"image not found: {img}", ran_at=_now())
    question = spec.vision_question or "Describe what this image shows in detail."
    answer, source = _vision_observe(img, question, timeout=timeout)
    if source == "none":
        return ProbeReceipt(IMAGE, UNAVAILABLE, spec.criterion_id,
                            summary="no vision backend and no OCR available", ran_at=_now())
    want = (spec.expect_visual or "").strip()
    if want:
        ok = want.lower() in answer.lower()
        # OCR cannot reliably judge structure/appearance: a structural miss under OCR is
        # reported as UNOBSERVABLE (downgrade), not a false FAIL.
        if not ok and source == "ocr":
            return ProbeReceipt(IMAGE, UNOBSERVABLE_STATUS, spec.criterion_id,
                                summary="OCR could not confirm the visual expectation; "
                                        "true vision required for an accurate verdict",
                                detail=f"want={want!r} not in OCR text", observed={"source": source},
                                ran_at=_now())
        status = PASS if ok else FAIL
        return ProbeReceipt(IMAGE, status, spec.criterion_id,
                            summary=f"image vision[{source}] {'affirms' if ok else 'denies'} {want!r}",
                            detail=answer[:600], observed={"source": source}, ran_at=_now())
    # no explicit expectation → return the observation as evidence for the Council
    return ProbeReceipt(IMAGE, PASS, spec.criterion_id,
                        summary=f"observed image via {source}", detail=answer[:600],
                        observed={"source": source}, ran_at=_now())


def _run_audio(spec: ProbeSpec, *, timeout: float, workdir: str = "") -> ProbeReceipt:
    """Observe what an audio file actually contains via transcription + assertion.

    Backend order: a registered transcribe backend (production wires e.g. faster-whisper)
    → the whisper.cpp CLI (`whisper-cli`, CPU/BLAS — present on this no-GPU host) →
    ffprobe structural facts when no transcriber exists and no transcript assertion is set.
    """
    raw_aud = spec.media_path or spec.path or spec.target
    if not raw_aud:
        return ProbeReceipt(AUDIO, ERROR, spec.criterion_id,
                            summary=f"audio not found: {raw_aud}", ran_at=_now())
    ok_aud, aud = _confine_to_workdir(raw_aud, workdir)
    if not ok_aud:
        return ProbeReceipt(AUDIO, ERROR, spec.criterion_id,
                            summary="audio probe path escapes workdir", detail=aud[:300], ran_at=_now())
    if not os.path.exists(aud):
        return ProbeReceipt(AUDIO, ERROR, spec.criterion_id,
                            summary=f"audio not found: {aud}", ran_at=_now())
    transcript: Optional[str] = None
    source = ""
    if callable(_TRANSCRIBE_BACKEND):
        try:
            transcript = str(_TRANSCRIBE_BACKEND(aud) or "")
            source = "registered"
        except Exception as exc:  # noqa: BLE001
            logger.debug("autopilot: transcribe backend failed (%s); trying hermes STT", exc)
    if transcript is None:
        hx = _hermes_transcribe(aud)
        if hx is not None:
            transcript, source = hx
    if transcript is None:
        # no transcriber available: structural facts are still observable via ffprobe,
        # but a transcript assertion cannot be checked → unavailable (downgrade).
        if spec.transcript_contains:
            return ProbeReceipt(AUDIO, UNAVAILABLE, spec.criterion_id,
                                summary="no transcribe backend (registered/whisper.cpp); cannot check transcript",
                                ran_at=_now())
        return _ffprobe_structural(spec, aud, AUDIO, timeout=timeout)
    want = (spec.transcript_contains or "").strip()
    if want:
        ok = want.lower() in transcript.lower()
        return ProbeReceipt(AUDIO, PASS if ok else FAIL, spec.criterion_id,
                            summary=f"transcript[{source}] {'contains' if ok else 'missing'} {want!r}",
                            detail=transcript[:600], observed={"source": source}, ran_at=_now())
    return ProbeReceipt(AUDIO, PASS, spec.criterion_id, summary=f"transcribed audio via {source}",
                        detail=transcript[:600], observed={"source": source}, ran_at=_now())


def _ffprobe_structural(spec: ProbeSpec, path: str, kind: str, *, timeout: float) -> ProbeReceipt:
    """Observe STRUCTURAL facts of a media file via ffprobe (codec/streams/duration)."""
    if not shutil.which("ffprobe"):
        return ProbeReceipt(kind, UNAVAILABLE, spec.criterion_id,
                            summary="ffprobe not available for structural observation", ran_at=_now())
    try:
        proc = subprocess.run(
            ["ffprobe", "-v", "error", "-show_format", "-show_streams", "-of", "json", path],
            capture_output=True, text=True, timeout=timeout)
        if proc.returncode != 0:
            return ProbeReceipt(kind, FAIL, spec.criterion_id,
                                summary=f"ffprobe could not decode {os.path.basename(path)}",
                                detail=(proc.stderr or "")[:300], ran_at=_now())
        data = json.loads(proc.stdout or "{}")
        nstreams = len(data.get("streams", []))
        dur = data.get("format", {}).get("duration", "?")
        return ProbeReceipt(kind, PASS, spec.criterion_id,
                            summary=f"{os.path.basename(path)} decodes: {nstreams} stream(s), {dur}s",
                            observed={"streams": nstreams, "duration": dur}, ran_at=_now())
    except Exception as exc:  # noqa: BLE001
        return ProbeReceipt(kind, ERROR, spec.criterion_id, summary="ffprobe error",
                            detail=str(exc)[:200], ran_at=_now())


def _run_video(spec: ProbeSpec, *, timeout: float, workdir: str) -> ProbeReceipt:
    """Observe what a video shows: sample a frame → agent vision, or structural ffprobe."""
    raw_vid = spec.media_path or spec.path or spec.target
    if not raw_vid:
        return ProbeReceipt(VIDEO, ERROR, spec.criterion_id,
                            summary=f"video not found: {raw_vid}", ran_at=_now())
    ok_vid, vid = _confine_to_workdir(raw_vid, workdir)
    if not ok_vid:
        return ProbeReceipt(VIDEO, ERROR, spec.criterion_id,
                            summary="video probe path escapes workdir", detail=vid[:300], ran_at=_now())
    if not os.path.exists(vid):
        return ProbeReceipt(VIDEO, ERROR, spec.criterion_id,
                            summary=f"video not found: {vid}", ran_at=_now())
    # appearance criterion → extract a frame and judge it with vision
    if (spec.expect_visual or spec.vision_question) and shutil.which("ffmpeg"):
        frame_slug = _safe_criterion_slug(spec.criterion_id, "v")
        probe_dir = tempfile.mkdtemp(prefix="council-probe-")
        frame = os.path.join(probe_dir, f"_frame_{frame_slug}_{int(datetime.now().timestamp())}.png")
        saved_shot = ""
        ts = max(0, spec.page)  # reuse 'page' as a seconds offset for the sampled frame
        try:
            try:
                subprocess.run(["ffmpeg", "-y", "-ss", str(ts), "-i", vid, "-frames:v", "1", frame],
                              capture_output=True, text=True, timeout=timeout)
            except (subprocess.SubprocessError, OSError):
                frame = ""
            if frame and os.path.exists(frame):
                saved_shot = frame
                fspec = ProbeSpec(kind=IMAGE, media_path=frame, vision_question=spec.vision_question,
                                  expect_visual=spec.expect_visual, criterion_id=spec.criterion_id)
                r = _run_image(fspec, timeout=timeout, workdir=workdir, allow_probe_tmp=True)
                r.kind = VIDEO  # report as a video observation
                r.screenshot_path = frame
                return r
        finally:
            _cleanup_probe_dir(probe_dir, shot_path=saved_shot)
    # otherwise structural observation
    return _ffprobe_structural(spec, vid, VIDEO, timeout=timeout)


def _run_document(spec: ProbeSpec, *, timeout: float, workdir: str) -> ProbeReceipt:
    """Observe the COMPILED/rendered document, not its source (§3.1).

    PDF: render page→image→vision when an appearance/structure expectation is set
    (vision required, §3.2); otherwise extract text via pdftotext and assert content.
    Password-protected / convert-needed / compile-needed cases are reported explicitly
    (UNAVAILABLE/UNOBSERVABLE), never a crash (§3 open-registry resilience).
    """
    raw_doc = spec.media_path or spec.path or spec.target
    if not raw_doc:
        return ProbeReceipt(DOCUMENT, ERROR, spec.criterion_id,
                            summary=f"document not found: {raw_doc}", ran_at=_now())
    ok_doc, doc = _confine_to_workdir(raw_doc, workdir)
    if not ok_doc:
        return ProbeReceipt(DOCUMENT, ERROR, spec.criterion_id,
                            summary="document probe path escapes workdir", detail=doc[:300], ran_at=_now())
    if not os.path.exists(doc):
        return ProbeReceipt(DOCUMENT, ERROR, spec.criterion_id,
                            summary=f"document not found: {doc}", ran_at=_now())
    ext = os.path.splitext(doc)[1].lower()

    if ext == ".pdf":
        # appearance/structure expectation → render the page and judge with vision
        if (spec.expect_visual or spec.vision_question) and shutil.which("pdftoppm"):
            png_slug = _safe_criterion_slug(spec.criterion_id, "p")
            probe_dir = tempfile.mkdtemp(prefix="council-probe-")
            png_base = os.path.join(probe_dir, f"_doc_{png_slug}_{int(datetime.now().timestamp())}")
            saved_shot = ""
            pageno = spec.page or 1
            cmd = ["pdftoppm", "-png", "-f", str(pageno), "-l", str(pageno), "-singlefile"]
            if spec.document_password:
                cmd += ["-upw", spec.document_password]
            cmd += [doc, png_base]
            try:
                try:
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
                except (subprocess.SubprocessError, OSError) as exc:
                    return ProbeReceipt(DOCUMENT, ERROR, spec.criterion_id,
                                        summary="pdftoppm render error", detail=str(exc)[:200], ran_at=_now())
                png = png_base + ".png"
                if proc.returncode != 0 or not os.path.exists(png):
                    low = (proc.stderr or "").lower()
                    if "password" in low or "encrypt" in low:
                        return ProbeReceipt(DOCUMENT, UNAVAILABLE, spec.criterion_id,
                                            summary="PDF is password-protected; no/invalid password supplied",
                                            detail=(proc.stderr or "")[:200], ran_at=_now())
                    return ProbeReceipt(DOCUMENT, FAIL, spec.criterion_id,
                                        summary="PDF did not render", detail=(proc.stderr or "")[:200], ran_at=_now())
                saved_shot = png
                fspec = ProbeSpec(kind=IMAGE, media_path=png, vision_question=spec.vision_question,
                                  expect_visual=spec.expect_visual, criterion_id=spec.criterion_id)
                r = _run_image(fspec, timeout=timeout, workdir=workdir, allow_probe_tmp=True)
                r.kind = DOCUMENT
                r.screenshot_path = png
                return r
            finally:
                _cleanup_probe_dir(probe_dir, shot_path=saved_shot)
        # text expectation → pdftotext extraction
        if shutil.which("pdftotext"):
            cmd = ["pdftotext"]
            if spec.document_password:
                cmd += ["-upw", spec.document_password]
            cmd += [doc, "-"]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            except Exception as exc:  # noqa: BLE001
                return ProbeReceipt(DOCUMENT, ERROR, spec.criterion_id,
                                    summary="pdftotext error", detail=str(exc)[:200], ran_at=_now())
            if proc.returncode != 0:
                low = (proc.stderr or "").lower()
                if "password" in low or "encrypt" in low:
                    return ProbeReceipt(DOCUMENT, UNAVAILABLE, spec.criterion_id,
                                        summary="PDF is password-protected", detail=(proc.stderr or "")[:200],
                                        ran_at=_now())
                return ProbeReceipt(DOCUMENT, FAIL, spec.criterion_id,
                                    summary="pdftotext failed", detail=(proc.stderr or "")[:200], ran_at=_now())
            text = proc.stdout or ""
            want = (spec.must_contain or spec.expect_body_contains or "").strip()
            if want:
                ok = want.lower() in text.lower()
                return ProbeReceipt(DOCUMENT, PASS if ok else FAIL, spec.criterion_id,
                                    summary=f"PDF text {'contains' if ok else 'missing'} {want!r}",
                                    detail=text[:600], ran_at=_now())
            if spec.must_be_nonempty:
                ok = bool(text.strip())
                return ProbeReceipt(DOCUMENT, PASS if ok else FAIL, spec.criterion_id,
                                    summary=f"PDF text {'present' if ok else 'empty'}",
                                    detail=text[:300], ran_at=_now())
            if spec.expect_visual or spec.vision_question:
                return ProbeReceipt(
                    DOCUMENT,
                    UNOBSERVABLE_STATUS,
                    spec.criterion_id,
                    summary="PDF visual check requires pdftoppm",
                    detail=text[:300],
                    ran_at=_now(),
                )
            return ProbeReceipt(DOCUMENT, PASS, spec.criterion_id, summary="extracted PDF text",
                                detail=text[:600], ran_at=_now())
        return ProbeReceipt(DOCUMENT, UNAVAILABLE, spec.criterion_id,
                            summary="no PDF backend (pdftoppm/pdftotext) available", ran_at=_now())

    # formats requiring a converter we may not have (docx/latex/odt/etc.)
    return ProbeReceipt(DOCUMENT, UNOBSERVABLE_STATUS, spec.criterion_id,
                        summary=f"no compiled-observation backend for '{ext}' documents",
                        detail="needs a converter/compiler (e.g. pandoc/latexmk) not present "
                               "→ downgrade to text judgment", ran_at=_now())


_ALLOWED_DESKTOP_ACTIONS = frozenset({"focus", "click", "mousemove", "type", "key", "wait", "screenshot"})


def detect_desktop_backends() -> dict[str, Any]:
    """Detect available desktop computer-use backends without mutating GUI state."""
    return {
        "platform": sys.platform,
        "x11_xdotool": bool(shutil.which("xdotool") and shutil.which("import")),
        "xvfb": bool(shutil.which("xvfb-run")),
        "macos_ax": bool(sys.platform == "darwin" and (shutil.which("osascript") or os.path.exists("/usr/bin/osascript"))),
    }


def _system_tmp_writable() -> bool:
    """Return True when /tmp accepts creating files (False inside Landlock sandbox)."""
    try:
        with tempfile.NamedTemporaryFile(dir="/tmp", prefix=".council-x11-"):
            return True
    except OSError:
        return False


def _run_desktop_app(spec: ProbeSpec, *, timeout: float, workdir: str) -> ProbeReceipt:
    """Drive a native desktop app via structured computer-use actions and capture a screenshot."""
    actions = list(spec.desktop_actions or [])
    if len(actions) > 25:
        return ProbeReceipt(DESKTOP_APP, ERROR, spec.criterion_id,
                            summary=f"desktop_app probe exceeded max 25 actions ({len(actions)})", ran_at=_now())
    for idx, act in enumerate(actions):
        if not isinstance(act, dict):
            return ProbeReceipt(DESKTOP_APP, ERROR, spec.criterion_id,
                                summary=f"desktop action #{idx} must be a dict", ran_at=_now())
        kind = str(act.get("action") or "").strip().lower()
        if kind not in _ALLOWED_DESKTOP_ACTIONS:
            return ProbeReceipt(DESKTOP_APP, ERROR, spec.criterion_id,
                                summary=f"unsupported desktop action '{kind}' (allowed: {sorted(_ALLOWED_DESKTOP_ACTIONS)})",
                                ran_at=_now())
    disp_mode = (spec.display or "auto").strip().lower()
    if disp_mode not in {"auto", "xvfb", "x11", "macos_ax", "ax"}:
        return ProbeReceipt(
            DESKTOP_APP,
            UNAVAILABLE,
            spec.criterion_id,
            summary=f"unsupported desktop_app display mode: {disp_mode}",
            ran_at=_now(),
        )
    if not spec.app_name and not spec.command and not actions:
        return ProbeReceipt(DESKTOP_APP, ERROR, spec.criterion_id,
                            summary="desktop_app probe missing app_name/command/desktop_actions", ran_at=_now())

    backends = detect_desktop_backends()
    if sys.platform == "darwin" and disp_mode in ("auto", "macos_ax", "ax"):
        if spec.command:
            return ProbeReceipt(DESKTOP_APP, UNAVAILABLE, spec.criterion_id,
                                summary="macos_ax does not support launching arbitrary command", ran_at=_now())
        for act in actions:
            if str(act.get("action") or "").strip().lower() == "mousemove":
                return ProbeReceipt(DESKTOP_APP, UNAVAILABLE, spec.criterion_id,
                                    summary="macos_ax does not support mousemove", ran_at=_now())
        osascript = shutil.which("osascript") or "/usr/bin/osascript"
        if not os.path.exists(osascript):
            return ProbeReceipt(DESKTOP_APP, UNAVAILABLE, spec.criterion_id,
                                summary="macos_ax osascript unavailable", ran_at=_now())
        probe_dir = tempfile.mkdtemp(prefix="council-probe-")
        shot_slug = _safe_criterion_slug(spec.criterion_id, "shot")
        shot_path = os.path.join(probe_dir, f"desktop_{shot_slug}_{int(datetime.now().timestamp())}.png")
        saved_shot = ""
        try:
            script_lines = ['tell application "System Events"']
            if spec.app_name:
                script_lines.append(f'  if not (exists process {json.dumps(spec.app_name)}) then return "__APP_NOT_RUNNING__"')
                script_lines.append(f'  set frontmost of process {json.dumps(spec.app_name)} to true')
            want_shot = spec.screenshot
            for act in actions:
                k = str(act.get("action") or "").strip().lower()
                if k == "focus":
                    target_win = str(act.get("window") or spec.app_name or "")
                    if target_win:
                        script_lines.append(f'  if not (exists process {json.dumps(target_win)}) then return "__APP_NOT_RUNNING__"')
                        script_lines.append(f'  set frontmost of process {json.dumps(target_win)} to true')
                elif k == "wait":
                    ms = max(0, min(10000, int(act.get("ms", 200))))
                    script_lines.append(f"  delay {ms / 1000.0:.3f}")
                elif k == "type":
                    script_lines.append(f'  keystroke {json.dumps(str(act.get("text", "")))}')
                elif k == "key":
                    _mac_keycodes = {
                        "return": 36, "enter": 36, "tab": 48, "escape": 53, "esc": 53,
                        "space": 49, "delete": 51, "backspace": 51, "forwarddelete": 117,
                        "left": 123, "right": 124, "down": 125, "up": 126,
                        "home": 115, "end": 119, "pageup": 116, "pagedown": 121,
                    }
                    raw_key = str(act.get("keys", ""))
                    code = _mac_keycodes.get(raw_key.strip().lower())
                    if code is not None:
                        script_lines.append(f"  key code {code}")
                    else:
                        script_lines.append(f'  keystroke {json.dumps(raw_key)}')
                elif k == "click":
                    script_lines.append(f'  click at {{{int(act.get("x", 0))}, {int(act.get("y", 0))}}}')
                elif k == "screenshot":
                    want_shot = True
            script_lines.append("end tell")
            proc = subprocess.run([osascript, "-e", "\n".join(script_lines)], capture_output=True, text=True, timeout=timeout)
            if "__APP_NOT_RUNNING__" in (proc.stdout or ""):
                return ProbeReceipt(DESKTOP_APP, UNAVAILABLE, spec.criterion_id,
                                    summary=f"macOS app {spec.app_name!r} not running", ran_at=_now())
            if proc.returncode != 0:
                return ProbeReceipt(DESKTOP_APP, FAIL, spec.criterion_id,
                                    summary="macOS desktop_app AppleScript failed",
                                    detail=(proc.stderr or "")[:300], ran_at=_now())
            if want_shot and shutil.which("screencapture"):
                sc = subprocess.run(["screencapture", "-x", shot_path], capture_output=True, timeout=min(timeout, 15))
                if sc.returncode == 0 and os.path.isfile(shot_path) and os.path.getsize(shot_path) > 0:
                    saved_shot = shot_path
            if want_shot and not saved_shot:
                return ProbeReceipt(DESKTOP_APP, FAIL, spec.criterion_id,
                                    summary="[macos_ax] desktop_app produced no screenshot",
                                    ran_at=_now())
            if saved_shot and (spec.expect_visual or spec.vision_question):
                vspec = ProbeSpec(
                    kind=IMAGE,
                    media_path=saved_shot,
                    vision_question=spec.vision_question,
                    expect_visual=spec.expect_visual,
                    criterion_id=spec.criterion_id,
                )
                vrec = _run_image(vspec, timeout=timeout, workdir=workdir, allow_probe_tmp=True)
                return ProbeReceipt(
                    DESKTOP_APP,
                    vrec.status,
                    spec.criterion_id,
                    summary=vrec.summary,
                    detail=vrec.detail,
                    screenshot_path=saved_shot,
                    observed={"backend": "macos_ax", "actions": len(actions), **(vrec.observed or {})},
                    ran_at=_now(),
                )
            return ProbeReceipt(DESKTOP_APP, PASS, spec.criterion_id,
                                summary=f"[macos_ax] executed {len(actions)} desktop action(s)",
                                screenshot_path=saved_shot,
                                observed={"backend": "macos_ax", "actions": len(actions)},
                                ran_at=_now())
        except Exception as exc:
            return ProbeReceipt(DESKTOP_APP, ERROR, spec.criterion_id,
                                summary="macos_ax desktop_app error", detail=str(exc)[:300], ran_at=_now())
        finally:
            _cleanup_probe_dir(probe_dir, shot_path=saved_shot)

    if not backends["x11_xdotool"]:
        return ProbeReceipt(DESKTOP_APP, UNAVAILABLE, spec.criterion_id,
                            summary="desktop_app probe backend unavailable (need xdotool+import or macOS System Events)",
                            detail=json.dumps(backends), ran_at=_now())
    need_xvfb = disp_mode == "xvfb" or not os.environ.get("DISPLAY")
    if need_xvfb and not backends["xvfb"]:
        return ProbeReceipt(DESKTOP_APP, UNAVAILABLE, spec.criterion_id,
                            summary="desktop_app probe requires DISPLAY or xvfb-run",
                            detail=json.dumps(backends), ran_at=_now())
    if need_xvfb and not _system_tmp_writable():
        return ProbeReceipt(DESKTOP_APP, UNAVAILABLE, spec.criterion_id,
                            summary="desktop_app xvfb backend unavailable (/tmp not writable under sandbox)",
                            detail=json.dumps(backends), ran_at=_now())

    probe_dir = tempfile.mkdtemp(prefix="council-probe-")
    shot_slug = _safe_criterion_slug(spec.criterion_id, "shot")
    shot_path = os.path.join(probe_dir, f"desktop_{shot_slug}_{int(datetime.now().timestamp())}.png")
    saved_shot = ""
    try:
        steps: list[str] = ["set -e"]
        if spec.command:
            ok_cmd, why_cmd = _verification.validate_command(spec.command)
            if not ok_cmd:
                return ProbeReceipt(DESKTOP_APP, ERROR, spec.criterion_id,
                                    summary=f"desktop_app command rejected: {why_cmd}", ran_at=_now())
            steps.append(f"( {spec.command} ) &")
            steps.append("APP_PID=$!")
            steps.append('trap \'kill "$APP_PID" 2>/dev/null || true\' EXIT')
            steps.append("sleep 0.4")
            steps.append('if ! kill -0 "$APP_PID" 2>/dev/null; then wait "$APP_PID"; fi')
        if spec.app_name:
            steps.append(f"xdotool search --name {shlex.quote(spec.app_name)} windowactivate --sync")
        want_shot = spec.screenshot
        for act in actions:
            k = str(act.get("action") or "").strip().lower()
            if k == "focus":
                target_win = str(act.get("window") or spec.app_name or "")
                if target_win:
                    steps.append(f"xdotool search --name {shlex.quote(target_win)} windowactivate --sync")
            elif k == "mousemove":
                x, y = int(act.get("x", 0)), int(act.get("y", 0))
                steps.append(f"xdotool mousemove --sync {x} {y}")
            elif k == "click":
                if "x" in act and "y" in act:
                    steps.append(f"xdotool mousemove --sync {int(act['x'])} {int(act['y'])}")
                btn = str(act.get("button", "1"))
                btn_num = {"left": "1", "middle": "2", "right": "3"}.get(btn, btn if btn in ("1", "2", "3") else "1")
                steps.append(f"xdotool click {btn_num}")
            elif k == "type":
                steps.append(f"xdotool type --delay 10 {shlex.quote(str(act.get('text', '')))}")
            elif k == "key":
                steps.append(f"xdotool key {shlex.quote(str(act.get('keys', '')))}")
            elif k == "wait":
                ms = max(0, min(10000, int(act.get("ms", 200))))
                steps.append(f"sleep {ms / 1000.0:.3f}")
            elif k == "screenshot":
                want_shot = True
        if want_shot:
            steps.append(f"import -window root {shlex.quote(shot_path)}")
        if spec.command:
            steps.append('kill "$APP_PID" 2>/dev/null || true')
        shell_cmd = "\n".join(steps)
        run_env = _verification._scrubbed_env(workdir)
        for _disp_k in ("DISPLAY", "XAUTHORITY"):
            if os.environ.get(_disp_k):
                run_env[_disp_k] = os.environ[_disp_k]
        cmd = ["xvfb-run", "-a", "bash", "-c", shell_cmd] if need_xvfb else ["bash", "-c", shell_cmd]
        proc = subprocess.run(cmd, cwd=workdir, env=run_env, capture_output=True, text=True, timeout=timeout)
        if proc.returncode != 0:
            return ProbeReceipt(DESKTOP_APP, FAIL, spec.criterion_id,
                                summary=f"[{'xvfb' if need_xvfb else 'x11'}] desktop_app failed (exit {proc.returncode})",
                                detail=(proc.stderr or proc.stdout or "")[:400], ran_at=_now())
        if os.path.isfile(shot_path) and os.path.getsize(shot_path) > 0:
            saved_shot = shot_path
        if want_shot and not saved_shot:
            return ProbeReceipt(DESKTOP_APP, FAIL, spec.criterion_id,
                                summary="[x11] desktop_app produced no screenshot",
                                detail=(proc.stderr or proc.stdout or "")[:400], ran_at=_now())
        if saved_shot and (spec.expect_visual or spec.vision_question):
            vspec = ProbeSpec(
                kind=IMAGE,
                media_path=saved_shot,
                vision_question=spec.vision_question,
                expect_visual=spec.expect_visual,
                criterion_id=spec.criterion_id,
            )
            vrec = _run_image(vspec, timeout=timeout, workdir=workdir, allow_probe_tmp=True)
            return ProbeReceipt(
                DESKTOP_APP,
                vrec.status,
                spec.criterion_id,
                summary=vrec.summary,
                detail=vrec.detail,
                screenshot_path=saved_shot,
                observed={"backend": "xvfb" if need_xvfb else "x11", "actions": len(actions), **(vrec.observed or {})},
                ran_at=_now(),
            )
        return ProbeReceipt(DESKTOP_APP, PASS, spec.criterion_id,
                            summary=f"[{'xvfb' if need_xvfb else 'x11'}] executed {len(actions)} desktop action(s)",
                            screenshot_path=saved_shot,
                            observed={"backend": "xvfb" if need_xvfb else "x11", "actions": len(actions)},
                            ran_at=_now())
    except subprocess.TimeoutExpired:
        return ProbeReceipt(DESKTOP_APP, FAIL, spec.criterion_id,
                            summary=f"desktop_app probe timed out after {timeout}s", ran_at=_now())
    except Exception as exc:
        return ProbeReceipt(DESKTOP_APP, ERROR, spec.criterion_id,
                            summary="desktop_app probe error", detail=str(exc)[:300], ran_at=_now())
    finally:
        _cleanup_probe_dir(probe_dir, shot_path=saved_shot)


# --------------------------------------------------------------------------- #
# public API                                                                   #
# --------------------------------------------------------------------------- #
def run_probe(spec: ProbeSpec, *, timeout: float = 60, workdir: Optional[str] = None) -> ProbeReceipt:
    """Run ONE probe and return its receipt. Never raises."""
    wd = workdir or os.getcwd()
    try:
        if spec.kind == UNOBSERVABLE:
            return ProbeReceipt(UNOBSERVABLE, UNOBSERVABLE_STATUS, spec.criterion_id,
                                summary="no observable proof exists for this criterion",
                                detail=spec.why_unobservable, ran_at=_now())
        if spec.kind == PROCESS:
            return _run_process(spec, timeout=timeout, workdir=wd)
        if spec.kind == BROWSER:
            return _run_browser(spec, timeout=timeout, workdir=wd)
        if spec.kind == HTTP:
            return _run_http(spec, timeout=timeout)
        if spec.kind == ARTIFACT:
            return _run_artifact(spec, workdir=wd)
        if spec.kind == CMX_PROVENANCE:
            return _run_cmx_provenance(spec)
        if spec.kind == IMAGE:
            return _run_image(spec, timeout=timeout, workdir=wd)
        if spec.kind == AUDIO:
            return _run_audio(spec, timeout=timeout, workdir=wd)
        if spec.kind == VIDEO:
            return _run_video(spec, timeout=timeout, workdir=wd)
        if spec.kind == DOCUMENT:
            return _run_document(spec, timeout=timeout, workdir=wd)
        if spec.kind == DESKTOP_APP:
            return _run_desktop_app(spec, timeout=timeout, workdir=wd)
        # OPEN REGISTRY (§3): an unknown modality is not a crash — it's an honest
        # "we can't observe this kind" → downgrade, with the kind named for the ADR.
        return ProbeReceipt(spec.kind or "unknown", UNOBSERVABLE_STATUS, spec.criterion_id,
                            summary=f"no probe backend for modality '{spec.kind}' → downgrade",
                            detail="unregistered modality; add a handler or treat as unobservable",
                            ran_at=_now())
    except Exception as exc:  # noqa: BLE001 — probe must never crash the gate
        logger.warning("autopilot: probe %s crashed (%s)", spec.kind, exc)
        return ProbeReceipt(spec.kind or "unknown", ERROR, spec.criterion_id,
                            summary="probe crashed", detail=str(exc)[:300], ran_at=_now())


def run_probes(specs: list, *, timeout: float = 60, workdir: Optional[str] = None) -> list:
    """Run a probe plan (list of ProbeSpec) and return receipts in order."""
    return [run_probe(s, timeout=timeout, workdir=workdir) for s in (specs or [])]


def format_probe_block(receipts: list, *, max_chars: int = 4000) -> str:
    """Render probe receipts as a Council-context block (the engine's observations)."""
    if not receipts:
        return ""
    lines = ["ENGINE PROBE RECEIPTS (the engine OBSERVED reality — ground truth, "
             "outside the agent's control):"]
    for r in receipts:
        lines.append("  " + r.as_evidence().replace("\n", "\n  "))
    return "\n".join(lines)[:max_chars]
