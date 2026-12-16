"""Browser backend auto-detection — the `browser` modality's backend layer (§3.3).

The `browser` probe must observe the RENDERED page (DOM/console/screenshot — the
source-vs-render trap). Several drivers can do that; this module picks the best AVAILABLE
one in the owner-specified preference order, **always preferring camoufox** for its
anti-bot-detection, and degrades fail-soft (no driver → the caller downgrades, never a
crash).

Preference order (design §3.3):
  1. camoufox REST shim   — ``CAMOFOX_URL`` set + ``{url}/health`` 200 (anti-detection,
                            Hermes-native). ``BROWSER_CDP_URL`` overrides it (CDP wins),
                            exactly as ``tools/browser_camofox.py`` does.
  2. camoufox via API/CLI — the python ``camoufox`` lib if importable (absent on this
                            host's venv today; recorded for completeness).
  3. playwright+chromium  — node + the global playwright module (the proven path today).
  4. mac_safari           — macOS Safari AppleScript / mac-safari automation (when explicitly
                            enabled or requested).
  5. selenium+webdriver   — selenium + geckodriver/firefox or chromedriver/chromium
                            (last-resort).

This module is detection-only: it answers "which backend, and is it reachable?" The
actual drive logic per backend lives in probes.py (playwright today; camoufox/selenium
drivers are additive). Detection never raises — every failure path returns a lower rung
or ``NONE``.
"""

from __future__ import annotations

import logging
import os
import shutil
import sys
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)

# Backend identifiers (ordered best→worst).
CAMOFOX_SHIM = "camofox_shim"        # the REST server (anti-detection, preferred)
CAMOUFOX_LIB = "camoufox_lib"        # python camoufox lib (API/CLI)
PLAYWRIGHT = "playwright"            # node + playwright chromium (proven path)
MAC_SAFARI = "mac_safari"            # AppleScript / mac-safari browser automation (macOS)
SELENIUM = "selenium"               # selenium + geckodriver/chromedriver
NONE = "none"                       # nothing available → caller downgrades

_PREFERENCE = (CAMOFOX_SHIM, CAMOUFOX_LIB, PLAYWRIGHT, MAC_SAFARI, SELENIUM)

# Global playwright module candidate (the verified-present path; same as probes.py).
_PW_INDEX_CANDIDATES = (
    os.path.expanduser("~/.nvm/versions/node/v22.22.3/lib/node_modules/playwright/index.js"),
)


@dataclass
class BrowserBackend:
    """The selected browser backend and how to reach it."""

    kind: str                          # one of the identifiers above
    detail: str = ""                   # human-readable: url / path / driver
    camofox_url: str = ""              # for CAMOFOX_SHIM
    playwright_index: str = ""         # for PLAYWRIGHT
    mac_safari_driver: str = ""        # for MAC_SAFARI
    webdriver: str = ""                # for SELENIUM: 'geckodriver' | 'chromedriver'

    @property
    def available(self) -> bool:
        return self.kind != NONE

    @property
    def anti_detection(self) -> bool:
        """True when the chosen backend is camoufox (the anti-bot-detection path)."""
        return self.kind in (CAMOFOX_SHIM, CAMOUFOX_LIB)


# --------------------------------------------------------------------------- #
# per-backend availability probes (each fail-soft)                              #
# --------------------------------------------------------------------------- #
def _camofox_url() -> str:
    """The configured camoufox REST URL, or '' — honoring the CDP override (CDP wins)."""
    # BROWSER_CDP_URL takes priority over camoufox, exactly as tools/browser_camofox.py
    # does: when the user explicitly connected a real CDP browser, don't shadow it.
    if os.environ.get("BROWSER_CDP_URL", "").strip():
        return ""
    return os.environ.get("CAMOFOX_URL", "").strip().rstrip("/")


def _camofox_shim_reachable(url: str, *, timeout: float = 4.0) -> bool:
    """Health-check the camoufox shim (GET {url}/health == 200). Fail-soft."""
    if not url:
        return False
    try:
        import urllib.request

        req = urllib.request.Request(f"{url}/health", headers={"User-Agent": "HermesAutopilot/probe"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec - operator-configured URL
            return resp.status == 200
    except Exception as exc:  # noqa: BLE001
        logger.debug("autopilot: camofox shim health-check failed (%s)", exc)
        return False


def _camoufox_lib_available() -> bool:
    """The python camoufox lib, if importable (absent on this host today)."""
    try:
        import importlib.util

        return importlib.util.find_spec("camoufox") is not None
    except Exception:  # noqa: BLE001
        return False


def _ver_key(p) -> tuple[int, ...]:
    import re

    return tuple(int(x) for x in re.findall(r"\d+", str(p)))


def _playwright_index() -> Optional[str]:
    """Locate the global playwright module index.js (node driver). Fail-soft."""
    from pathlib import Path

    nvm_dir = Path.home() / ".nvm" / "versions" / "node"
    has_nvm_node = nvm_dir.is_dir() and any(
        p.is_file() and os.access(p, os.X_OK) for p in nvm_dir.glob("*/bin/node")
    )
    if not (shutil.which("node") or has_nvm_node):
        return None
    env_pw = os.environ.get("PLAYWRIGHT_INDEX_PATH", "").strip()
    if env_pw and os.path.exists(env_pw):
        return env_pw
    if nvm_dir.is_dir():
        for np_path in sorted(nvm_dir.glob("*/lib/node_modules/playwright/index.js"), key=_ver_key, reverse=True):
            if np_path.exists():
                return str(np_path)
    for p_str in _PW_INDEX_CANDIDATES:
        if os.path.exists(p_str):
            return p_str
    try:
        import subprocess

        root = subprocess.run(["npm", "root", "-g"], capture_output=True, text=True,
                              timeout=10).stdout.strip()
        cand = os.path.join(root, "playwright", "index.js")
        if os.path.exists(cand):
            return cand
    except Exception as exc:
        logger.debug("playwright global npm root lookup failed: %s", exc)
    return None


def _mac_safari_available(*, explicit: bool = False) -> tuple[bool, str]:
    """Detect mac-safari / AppleScript Safari capability without launching Safari."""
    if sys.platform != "darwin":
        return False, ""
    osascript = shutil.which("osascript") or ("/usr/bin/osascript" if os.path.exists("/usr/bin/osascript") else "")
    if not osascript:
        return False, ""
    try:
        import importlib.util

        if importlib.util.find_spec("mac_safari") is not None:
            return True, "mac_safari"
    except Exception as exc:
        logger.debug("mac_safari spec lookup failed: %s", exc)
    cli = shutil.which("mac-safari")
    if cli:
        return True, cli
    env_flag = os.environ.get("COUNCIL_MAC_SAFARI", "").strip().lower() in {"1", "true", "yes", "on"}
    if explicit or env_flag:
        return True, osascript
    return False, ""


def _selenium_webdriver() -> Optional[str]:
    """Return an available selenium webdriver name, or None. Prefers gecko (firefox)."""
    try:
        import importlib.util

        if importlib.util.find_spec("selenium") is None:
            return None
    except Exception:  # noqa: BLE001
        return None
    if shutil.which("geckodriver") and (shutil.which("firefox") or shutil.which("firefox-esr")):
        return "geckodriver"
    if shutil.which("chromedriver") and (shutil.which("chromium") or shutil.which("chromium-browser")
                                         or shutil.which("google-chrome")):
        return "chromedriver"
    return None


# --------------------------------------------------------------------------- #
# the detection ladder                                                         #
# --------------------------------------------------------------------------- #
def detect_browser_backend(*, prefer: tuple | str = _PREFERENCE) -> BrowserBackend:
    """Pick the best AVAILABLE browser backend in the owner-specified order.

    Always prefers camoufox (anti-detection). Returns ``BrowserBackend(kind=NONE)`` when
    nothing is reachable, so the browser probe DOWNGRADES (never crashes). The ``prefer``
    order can be overridden (e.g. to force a specific backend in a test).
    """
    if isinstance(prefer, str):
        pref_norm = prefer.strip().lower()
        pref_order: tuple = (pref_norm,) + tuple(p for p in _PREFERENCE if p != pref_norm) if pref_norm else _PREFERENCE
    else:
        pref_order = tuple(prefer) if prefer else _PREFERENCE
    for kind in pref_order:
        if kind == CAMOFOX_SHIM:
            url = _camofox_url()
            if url and _camofox_shim_reachable(url):
                return BrowserBackend(CAMOFOX_SHIM, detail=url, camofox_url=url)
        elif kind == CAMOUFOX_LIB:
            if _camoufox_lib_available():
                return BrowserBackend(CAMOUFOX_LIB, detail="python camoufox lib")
        elif kind == PLAYWRIGHT:
            idx = _playwright_index()
            if idx:
                return BrowserBackend(PLAYWRIGHT, detail=idx, playwright_index=idx)
        elif kind == MAC_SAFARI:
            ok_ms, ms_drv = _mac_safari_available(explicit=bool(pref_order and pref_order[0] == MAC_SAFARI))
            if ok_ms:
                return BrowserBackend(MAC_SAFARI, detail=ms_drv, mac_safari_driver=ms_drv)
        elif kind == SELENIUM:
            drv = _selenium_webdriver()
            if drv:
                return BrowserBackend(SELENIUM, detail=drv, webdriver=drv)
    return BrowserBackend(NONE, detail="no browser backend reachable")


def describe_backends() -> dict:
    """A diagnostic snapshot of which backends are present (for ADR/doctor)."""
    ms_ok, _ = _mac_safari_available(explicit=False)
    return {
        CAMOFOX_SHIM: bool(_camofox_url() and _camofox_shim_reachable(_camofox_url())),
        CAMOUFOX_LIB: _camoufox_lib_available(),
        PLAYWRIGHT: bool(_playwright_index()),
        MAC_SAFARI: ms_ok,
        SELENIUM: bool(_selenium_webdriver()),
    }
