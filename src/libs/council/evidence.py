"""Evidence retrieval with hard SSRF guards.

Fetches caller-supplied URLs (and, optionally, DuckDuckGo HTML search results),
strips them to text snippets, and returns ``verified_sources`` (what WE actually
fetched) separately from any URLs a model merely cites. Every target is
validated against a deny-list of non-public IP ranges *before* a socket is
opened, and again on every redirect hop.

Network is optional: uses ``httpx`` when present, else stdlib ``urllib``. With no
network or all-blocked targets it returns an empty bundle with recorded errors —
the council still runs, just without verified evidence.

Security model (SSRF):
  * scheme must be http/https;
  * the host must resolve ONLY to public IPs — loopback, private, link-local,
    multicast, reserved, unspecified, and IPv4-mapped equivalents are blocked;
  * redirects are followed manually, re-validating each hop;
  * response body is size-capped.
"""

from __future__ import annotations

import http.client
import importlib
import ipaddress
import os
import re
import socket
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _timeout() -> float:
    try:
        return float(os.environ.get("COUNCIL_EVIDENCE_TIMEOUT", "8"))
    except (TypeError, ValueError):
        return 8.0


def _max_bytes() -> int:
    return _env_int("COUNCIL_EVIDENCE_MAX_BYTES", 200_000)


def _max_urls() -> int:
    return _env_int("COUNCIL_EVIDENCE_MAX_URLS", 6)


def _search_enabled() -> bool:
    return os.environ.get("COUNCIL_EVIDENCE_SEARCH", "0").strip().lower() not in {"0", "false", "no", "off", ""}


@dataclass
class VerifiedSource:
    url: str
    title: str
    snippet: str
    bytes: int
    fetched_at: str

    def to_dict(self) -> dict[str, Any]:
        return {"url": self.url, "title": self.title, "snippet": self.snippet, "bytes": self.bytes, "fetched_at": self.fetched_at}


@dataclass
class EvidenceBundle:
    verified_sources: list[VerifiedSource] = field(default_factory=list)
    evidence_errors: list[dict[str, str]] = field(default_factory=list)
    search_used: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified_sources": [s.to_dict() for s in self.verified_sources],
            "evidence_errors": self.evidence_errors,
            "search_used": self.search_used,
        }


# --------------------------------------------------------------------------- #
# SSRF guard                                                                   #
# --------------------------------------------------------------------------- #
class BlockedURLError(Exception):
    pass


# Extra special-use ranges that some stdlib versions do not flag via is_private/
# is_reserved. Defense-in-depth for SSRF (CGNAT, IETF/TEST-NET/benchmark/6to4).
_EXTRA_BLOCKED = [
    ipaddress.ip_network("100.64.0.0/10"),    # RFC 6598 CGNAT
    ipaddress.ip_network("192.0.0.0/24"),     # RFC 6890 IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),     # TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),   # TEST-NET-3
    ipaddress.ip_network("198.18.0.0/15"),    # RFC 2544 benchmarking
    ipaddress.ip_network("192.88.99.0/24"),   # 6to4 relay anycast
    ipaddress.ip_network("64:ff9b::/96"),     # NAT64
    ipaddress.ip_network("2001:db8::/32"),    # IPv6 documentation
]


def _ip_is_public(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False
    for net in _EXTRA_BLOCKED:
        if addr.version == net.version and addr in net:
            return False
    return True


def _resolve_validated_ips(url: str) -> tuple[str, str, list[str]]:
    """Return ``(host, scheme, sorted_public_ips)`` if the URL is safe to fetch; else raise.

    Resolves the host and requires EVERY resolved address to be public.
    """
    try:
        parsed = urllib.parse.urlparse(url)
        port = parsed.port
    except ValueError as exc:
        raise BlockedURLError(f"invalid url: {exc}") from exc
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise BlockedURLError(f"scheme not allowed: {scheme or '(none)'}")
    host = parsed.hostname
    if not host:
        raise BlockedURLError("missing host")
    # A bare IP literal: validate directly.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if not _ip_is_public(host):
            raise BlockedURLError(f"non-public IP: {host}")
        return host, scheme, [host]
    # Hostname: resolve and require ALL addresses public (block DNS rebinding to
    # a private range tucked behind a public name).
    try:
        infos = socket.getaddrinfo(host, port or (443 if scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise BlockedURLError(f"dns resolution failed: {exc}") from exc
    resolved = {str(info[4][0]) for info in infos}
    if not resolved:
        raise BlockedURLError("no addresses resolved")
    for ip in resolved:
        if not _ip_is_public(ip):
            raise BlockedURLError(f"resolves to non-public IP: {ip}")
    return host, scheme, sorted(resolved, key=lambda ip: (ipaddress.ip_address(ip).version, ip))


def _validate_url(url: str) -> tuple[str, str]:
    """Return ``(host, scheme)`` if the URL is safe to fetch; else raise.

    Resolves the host and requires EVERY resolved address to be public.
    """
    host, scheme, _ = _resolve_validated_ips(url)
    return host, scheme


def _build_pinned_opener(pinned_ip: str, *, ssl_context: Any | None = None) -> urllib.request.OpenerDirector:
    """Build a urllib opener that connects strictly to ``pinned_ip`` without re-resolving DNS,
    while preserving the original ``Host`` header and TLS ``server_hostname``."""

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def http_error_302(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any) -> Any:
            raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)

        http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    class _PinnedHTTPConnection(http.client.HTTPConnection):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self._create_connection = self._pinned_create_connection

        def _pinned_create_connection(self, address: tuple[str, int], *args: Any, **kwargs: Any) -> socket.socket:
            return socket.create_connection((pinned_ip, address[1]), *args, **kwargs)

    class _PinnedHTTPSConnection(http.client.HTTPSConnection):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self._create_connection = self._pinned_create_connection

        def _pinned_create_connection(self, address: tuple[str, int], *args: Any, **kwargs: Any) -> socket.socket:
            return socket.create_connection((pinned_ip, address[1]), *args, **kwargs)

    class _PinnedHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
            return self.do_open(_PinnedHTTPConnection, req)

    class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
        def __init__(self, context: Any | None = None) -> None:
            super().__init__(context=context)
            self._pinned_context = context

        def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
            return self.do_open(_PinnedHTTPSConnection, req, context=self._pinned_context)

    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirect,
        _PinnedHTTPHandler,
        _PinnedHTTPSHandler(context=ssl_context),
    )


# --------------------------------------------------------------------------- #
# fetch                                                                        #
# --------------------------------------------------------------------------- #
_TAG_RE = re.compile(r"<(script|style)[^>]*>.*?</\1>", re.DOTALL | re.IGNORECASE)
_HTML_RE = re.compile(r"<[^>]+>")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.DOTALL | re.IGNORECASE)
_WS_RE = re.compile(r"\s+")


def _html_to_text(raw: str) -> tuple[str, str]:
    title_m = _TITLE_RE.search(raw)
    title = _WS_RE.sub(" ", _HTML_RE.sub("", title_m.group(1))).strip() if title_m else ""
    body = _TAG_RE.sub(" ", raw)
    body = _HTML_RE.sub(" ", body)
    body = _WS_RE.sub(" ", body).strip()
    return title, body


def _fetch_one(url: str, *, timeout: float, max_bytes: int, max_redirects: int = 3) -> VerifiedSource:
    """Fetch a single URL with per-hop SSRF validation. Raises on block/error."""
    current = url
    for _hop in range(max_redirects + 1):
        _host, _scheme, ips = _resolve_validated_ips(current)
        last_exc: Exception | None = None
        raw = final_url = ""
        status = 0
        location: str | None = None
        for ip in ips:
            try:
                raw, final_url, status, location = _http_get(
                    current, timeout=timeout, max_bytes=max_bytes, pinned_ip=ip
                )
                last_exc = None
                break
            except urllib.error.HTTPError:
                raise
            except (urllib.error.URLError, OSError, TimeoutError) as exc:
                last_exc = exc
        if last_exc is not None:
            raise last_exc
        if status in (301, 302, 303, 307, 308) and location:
            current = urllib.parse.urljoin(current, location)
            continue
        if status >= 400:
            raise BlockedURLError(f"http {status}")
        title, text = _html_to_text(raw)
        snippet = text[:1500]
        return VerifiedSource(
            url=final_url,
            title=title[:200],
            snippet=snippet,
            bytes=len(raw.encode("utf-8", "replace")),
            fetched_at=datetime.now(timezone.utc).isoformat(),
        )
    raise BlockedURLError("too many redirects")


def _http_get(
    url: str, *, timeout: float, max_bytes: int, pinned_ip: str | None = None
) -> tuple[str, str, int, str | None]:
    """Return ``(body, final_url, status, location)``. Uses pinned urllib when ``pinned_ip`` is given; else prefers httpx.

    Redirects are NOT auto-followed (caller re-validates each hop).
    """
    if pinned_ip is None:
        try:
            httpx = importlib.import_module("httpx")
        except ImportError:
            httpx = None
        if httpx is not None:
            with httpx.Client(follow_redirects=False, timeout=timeout, trust_env=False) as client:
                with client.stream("GET", url, headers={"User-Agent": "TheCouncil/evidence"}) as resp:
                    buf = bytearray()
                    for chunk in resp.iter_bytes():
                        if not chunk:
                            continue
                        need = max_bytes - len(buf)
                        if need <= 0:
                            break
                        buf.extend(chunk[:need])
                        if len(buf) >= max_bytes:
                            break
                    enc = resp.encoding or "utf-8"
                    body = bytes(buf[:max_bytes]).decode(enc, errors="replace")
                    loc = resp.headers.get("location")
                    return body, str(resp.url), resp.status_code, loc
    req = urllib.request.Request(url, headers={"User-Agent": "TheCouncil/evidence"})

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def http_error_302(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any) -> Any:
            raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)

        http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    opener = _build_pinned_opener(pinned_ip) if pinned_ip is not None else urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:  # nosec - validated above
            data = resp.read(max_bytes)
            charset = resp.headers.get_content_charset() or "utf-8"
            return data.decode(charset, "replace"), resp.geturl(), resp.status, resp.headers.get("location")
    except urllib.error.HTTPError as exc:
        loc = exc.headers.get("location") if exc.headers else None
        return "", url, exc.code, loc


# --------------------------------------------------------------------------- #
# public API                                                                  #
# --------------------------------------------------------------------------- #
def fetch_evidence(
    urls: list[str] | None = None,
    *,
    search_query: str | None = None,
    sources: list[str] | dict[str, str] | None = None,
    timeout: float | None = None,
    max_urls: int | None = None,
) -> EvidenceBundle:
    """Fetch supplied URLs (+ optional search results + skill-backed sources) under SSRF guards.

    ``search_query`` resolves via the registered search backend (Hermes web_search
    -> Firecrawl/searxng) when wired, else the built-in DuckDuckGo scrape; every
    resulting URL is still SSRF-validated before fetch.

    ``sources`` queries registered skill-backed evidence sources (jira/confluence/
    splunk). Either a list of source names (each queried with ``search_query``) or a
    {name: query} mapping. Their returned text is recorded as verified sources with a
    ``source:<name>`` provenance handle (no URL fetch). Unregistered sources are
    recorded as errors, never raised.
    """
    bundle = EvidenceBundle()
    timeout = timeout if timeout is not None else _timeout()
    max_urls = max_urls if max_urls is not None else _max_urls()
    max_bytes = _max_bytes()

    targets: list[str] = list(urls or [])
    if search_query and _search_enabled():
        try:
            found, _backend = _run_search(search_query, timeout=timeout, limit=max_urls)
            bundle.search_used = True
            targets.extend(found)
        except Exception as exc:  # noqa: BLE001
            bundle.evidence_errors.append({"url": f"search:{search_query}", "reason": str(exc)[:200]})

    # Skill-backed sources: trusted text the skill already fetched (no URL fetch).
    if sources:
        src_queries: dict[str, str] = (
            sources if isinstance(sources, dict)
            else {name: (search_query or "") for name in sources}
        )
        for name, q in src_queries.items():
            try:
                rows = _query_evidence_source(name, q, max_items=max_urls)
                bundle.verified_sources.extend(rows)
            except Exception as exc:  # noqa: BLE001 - a bad source must never abort the council
                bundle.evidence_errors.append({"url": f"source:{name}", "reason": str(exc)[:200]})

    seen: set[str] = set()
    for url in targets:
        if len(bundle.verified_sources) >= max_urls:
            break
        if url in seen:
            continue
        seen.add(url)
        try:
            bundle.verified_sources.append(_fetch_one(url, timeout=timeout, max_bytes=max_bytes))
        except Exception as exc:  # noqa: BLE001 — a bad URL must never abort the council
            bundle.evidence_errors.append({"url": url, "reason": str(exc)[:200]})
    return bundle


_DDG_LINK_RE = re.compile(r'<a[^>]+class="result__a"[^>]+href="([^"]+)"', re.IGNORECASE)


# --------------------------------------------------------------------------- #
# Pluggable evidence backends (web search + skill-backed sources)             #
#                                                                              #
# evidence.py runs INSIDE the council engine, which cannot import the host     #
# agent's tools across the process boundary (same constraint probes.py has for #
# vision/transcribe). So production WIRES the richer backends in via these     #
# register_* hooks; with nothing wired, evidence.py degrades to the built-in   #
# SSRF-guarded URL fetch + DuckDuckGo HTML search (unchanged default).         #
#                                                                              #
#   register_search_backend(fn)  fn(query, limit) -> list[str] (urls)          #
#       Production wires Hermes web_search here - Firecrawl-backed when         #
#       FIRECRAWL_API_KEY is set, else the native searxng-search skill          #
#       (fallback_for_toolsets:[web], no API key). Returned URLs are STILL      #
#       re-validated by the SSRF guard before any fetch.                        #
#                                                                              #
#   register_evidence_source(name, fn)  fn(query) -> list[dict]                #
#       A skill-backed source (jira / confluence / splunk). Returns ALREADY-    #
#       TEXT evidence (the skill did the authenticated fetch), each item a      #
#       {url?, title, snippet} dict. Recorded as a verified source with a       #
#       source:<name> provenance handle instead of a fetched URL.              #
# --------------------------------------------------------------------------- #
_SEARCH_BACKEND = None            # callable(query, limit) -> list[str] of urls
_EVIDENCE_SOURCES: dict[str, Any] = {}   # name -> callable(query) -> list[dict]


def register_search_backend(fn) -> None:
    """Production wires Hermes web_search (Firecrawl/searxng) here."""
    global _SEARCH_BACKEND
    _SEARCH_BACKEND = fn


def register_evidence_source(name: str, fn) -> None:
    """Register a skill-backed evidence source (e.g. 'jira', 'confluence', 'splunk').

    fn(query) -> list[{url?, title, snippet}] returns text the skill already
    fetched under the operator's auth. Idempotent; re-registering replaces.
    """
    if not name or not callable(fn):
        return
    _EVIDENCE_SOURCES[str(name).strip().lower()] = fn


def registered_evidence_sources() -> tuple:
    """Names of the currently-registered skill-backed sources (for diagnostics)."""
    return tuple(sorted(_EVIDENCE_SOURCES))


def _run_search(query: str, *, timeout: float, limit: int) -> tuple:
    """Resolve a search query to candidate URLs.

    Prefers the registered backend (Hermes web_search -> Firecrawl/searxng); falls
    back to the built-in DuckDuckGo HTML scrape. Returns (urls, backend_label).
    """
    if callable(_SEARCH_BACKEND):
        try:
            urls = list(_SEARCH_BACKEND(query, limit) or [])
            return [u for u in urls if isinstance(u, str) and u.startswith("http")], "web_search"
        except Exception as exc:  # noqa: BLE001 - fall through to DDG, never abort
            import logging
            logging.getLogger(__name__).debug("council: search backend failed (%s); using ddg", exc)
    return _duckduckgo_search(query, timeout=timeout, limit=limit), "duckduckgo"


def _query_evidence_source(name: str, query: str, *, max_items: int) -> list:
    """Query one registered skill-backed source -> VerifiedSource rows (text, no fetch)."""
    fn = _EVIDENCE_SOURCES.get(name.strip().lower())
    if not callable(fn):
        raise BlockedURLError(f"no such evidence source: {name}")
    out = []
    for item in (fn(query) or [])[:max_items]:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "").strip()[:200]
        snippet = str(item.get("snippet") or item.get("text") or "").strip()[:1500]
        handle = str(item.get("url") or f"source:{name}").strip()
        if not snippet:
            continue
        out.append(VerifiedSource(
            url=handle,
            title=title,
            snippet=snippet,
            bytes=len(snippet.encode("utf-8", "replace")),
            fetched_at=datetime.now(timezone.utc).isoformat(),
        ))
    return out



# --------------------------------------------------------------------------- #
# citation / source-quality scoring (F3)                                       #
# --------------------------------------------------------------------------- #
# Coarse authority tiers by TLD / known-host class. Heuristic and offline — it
# ranks reachability + relevance + authority, it does not assert truth.
_AUTHORITY_TIERS = {
    1.0: (".gov", ".mil", ".edu", ".int"),
    0.85: ("nih.gov", "who.int", "ietf.org", "rfc-editor.org", "nist.gov", "iso.org"),
    0.8: (".ac.uk", ".edu.au", "arxiv.org", "acm.org", "ieee.org", "nature.com", "science.org"),
    0.6: (".org",),
    0.5: (".com", ".net", ".io", ".dev"),
}
_STOPWORDS = {
    "the", "a", "an", "and", "or", "of", "to", "in", "is", "are", "for", "on",
    "with", "that", "this", "it", "as", "be", "by", "at", "from", "we", "should",
}


def _tokens(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9]+", (text or "").lower()) if len(w) > 2 and w not in _STOPWORDS}


def _authority(url: str) -> float:
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    best = 0.4
    for score, needles in _AUTHORITY_TIERS.items():
        if any(host.endswith(n) or n in host for n in needles):
            best = max(best, score)
    if url.lower().startswith("https://"):
        best = min(1.0, best + 0.05)
    return best


def score_sources(bundle: "EvidenceBundle", claim: str) -> list[dict[str, Any]]:
    """Score each verified source 0..1 on reachability+relevance+authority+specificity.

    Deterministic and network-free. Higher means a more credible, on-topic,
    authoritative citation — used to ranked-order sources and to inform how far
    the accuracy ceiling may relax.
    """
    claim_tokens = _tokens(claim)
    scored: list[dict[str, Any]] = []
    for src in bundle.verified_sources:
        snippet_tokens = _tokens(src.snippet)
        overlap = (len(claim_tokens & snippet_tokens) / len(claim_tokens)) if claim_tokens else 0.0
        relevance = min(1.0, overlap * 2.0)  # full credit at 50% term coverage
        authority = _authority(src.url)
        specificity = min(1.0, len(src.snippet) / 800.0)
        reachable = 1.0  # it's in verified_sources, so it was fetched
        quality = round(0.35 * reachable + 0.30 * relevance + 0.25 * authority + 0.10 * specificity, 4)
        scored.append({
            "url": src.url,
            "title": src.title,
            "citation_quality": quality,
            "relevance": round(relevance, 4),
            "authority": round(authority, 4),
            "specificity": round(specificity, 4),
        })
    scored.sort(key=lambda s: s["citation_quality"], reverse=True)
    return scored


def citation_quality_aggregate(scored: list[dict[str, Any]]) -> float:
    """Aggregate citation quality (best source dominates, breadth adds a little)."""
    if not scored:
        return 0.0
    top = scored[0]["citation_quality"]
    breadth = min(1.0, len(scored) / 3.0)
    return round(min(1.0, top * (0.8 + 0.2 * breadth)), 4)


def _duckduckgo_search(query: str, *, timeout: float, limit: int = 5) -> list[str]:
    """Best-effort DuckDuckGo HTML search → list of public result URLs.

    Each URL is later re-validated by the SSRF guard before fetch.
    """
    endpoint = "https://html.duckduckgo.com/html/?q=" + urllib.parse.quote(query)
    _host, _scheme, ips = _resolve_validated_ips(endpoint)
    raw = ""
    status = 0
    last_exc: Exception | None = None
    for ip in ips:
        try:
            raw, _final, status, _loc = _http_get(
                endpoint, timeout=timeout, max_bytes=_max_bytes(), pinned_ip=ip
            )
            last_exc = None
            break
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            last_exc = exc
    if last_exc is not None:
        raise last_exc
    if status >= 400:
        raise BlockedURLError(f"search http {status}")
    out: list[str] = []
    for m in _DDG_LINK_RE.finditer(raw):
        href = m.group(1)
        # DDG wraps targets in a redirect; pull out the uddg= param when present.
        parsed = urllib.parse.urlparse(href)
        qs = urllib.parse.parse_qs(parsed.query)
        target = qs.get("uddg", [href])[0]
        if target.startswith("http"):
            out.append(target)
        if len(out) >= limit:
            break
    return out
