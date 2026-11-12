"""CWP2SHELL — UI layer: pink banner, campaign menu, green result blocks."""
from __future__ import annotations

import os
import sys

# ANSI
PINK = "\033[95m"
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
DIM = "\033[2m"
BOLD = "\033[1m"
RESET = "\033[0m"

if os.name == "nt":  # enable VT on old Windows consoles
    os.system("")

WIDTH = 60

# banner payload — swap these to re-brand for another project
CVE_IDS = "CVE-2026-73695 / 73696 / 73697 / 77876 / 77877 / 77878 / 77879 / 77880 / 77881 / 104080"
TARGET_DESC = "CONTROL WEB PANEL (CWP) < 1.29"
CHAIN_DESC = "UNAUTH MODULE DISPATCH (EAR+LFI) > HOST RCE > LOOPBACK API > ROOT"


def banner():
    lines = [
        "=" * WIDTH,
        "Author: 0xfay x Alpha Labs",
        f"● {CVE_IDS}",
        f"● {TARGET_DESC}",
        CHAIN_DESC,
        "=" * WIDTH,
    ]
    return "\n".join(f"{PINK}{ln}{RESET}" for ln in lines)


def menu() -> str:
    lines = [
        PINK + "=" * WIDTH + RESET,
        f"{BOLD}{PINK}  0xfay x Alpha Labs — CWP2SHELL menu{RESET}",
        PINK + "=" * WIDTH + RESET,
        f"  {GREEN}[1]{RESET} Single target  — SCAN    (detect only)",
        f"  {GREEN}[2]{RESET} Single target  — EXPLOIT (destructive)",
        f"  {GREEN}[3]{RESET} Mass targets   — SCAN    (detect only)",
        f"  {GREEN}[4]{RESET} Mass targets   — EXPLOIT (destructive)",
        f"  {DIM}[0]{RESET} Exit",
    ]
    return "\n".join(lines)


def box(title: str, rows=None, colour: str = GREEN, width: int = 48) -> str:
    """Framed result block. `title` is centred in a band of '=' of the given width."""
    t = f" {title.strip()} "
    bar = "=" * max(0, (width - len(t)) // 2) + t + "=" * max(0, (width - len(t) + 1) // 2)
    out = [f"{colour}{bar}{RESET}"]
    for row in rows or []:
        if isinstance(row, tuple):
            k, v = row
            out.append(f"{BOLD}{colour}{k}:{RESET} {v}")
        else:
            out.append(f"{colour}{row}{RESET}")
    out.append(f"{colour}{'=' * width}{RESET}")
    return "\n".join(out)


def exploited_block(url, status, method, shell="", uploader="", extra=None) -> str:
    rows = [
        ("URL", url),
        ("STATUS", status),
        ("METHOD", method),
    ]
    if shell:
        rows.append(("SHELL", shell))
    if uploader:
        rows.append(("UPLOADER", uploader))
    for k, v in (extra or []):
        rows.append((k, v))
    return box("EXPLOITED", rows, GREEN)


def vuln_block(url, status, method, shell="", uploader="", extra=None) -> str:
    rows = [
        ("URL", url),
        ("STATUS", status),
        ("METHOD", method),
    ]
    if shell:
        rows.append(("SHELL", shell))
    if uploader:
        rows.append(("UPLOADER", uploader))
    for k, v in (extra or []):
        rows.append((k, v))
    return box("VULNERABLE", rows, GREEN)


# --- URL derivation for result blocks ---------------------------------------------

# path prefixes that are served by the panel's webserver, mapped to a URL prefix
WEB_ROOT_MAP = (
    ("/var/www/html/", "/"),
    ("/usr/local/apache/htdocs/", "/"),
    ("/usr/local/cwpsrv/var/services/", "/"),
)


def webshell_url(base: str, on_box_path: str, cmd: str = "id") -> str:
    """Turn an on-box shell path into a usable URL when the path is web-served.
    A non-served path (e.g. /tmp) is returned as a labelled note, never as a fake URL."""
    for prefix, url_prefix in WEB_ROOT_MAP:
        if on_box_path.startswith(prefix):
            rel = on_box_path[len(prefix):].lstrip("/")
            return f"{base.rstrip('/')}{url_prefix}{rel}?cmd={cmd}"
    return f"(not web-served) {on_box_path}  -> run via module include"


def web_path_url(base: str, on_box_path: str) -> str:
    """Map an on-box path to a URL only when it is web-served (else empty)."""
    for prefix, url_prefix in WEB_ROOT_MAP:
        if on_box_path.startswith(prefix):
            rel = on_box_path[len(prefix):].lstrip("/")
            return f"{base.rstrip('/')}{url_prefix}{rel}"
    return ""


def uploader_url(base: str, on_box_path: str) -> str:
    """Report the file-write landing path. In CWP the writable web root for a hosting
    account is /home/<user>/public_html, served as http://<domain>/<file>."""
    if "/public_html/" in on_box_path:
        rel = on_box_path.split("/public_html/", 1)[1]
        return f"{base.rstrip('/')}/{rel}   (via the account's own docroot)"
    return ""


def sub_banner(name: str, mode: str, count: int = 0) -> str:
    """Sub-banner reused at the top of every run (single or mass)."""
    mid = "MASS" if count > 1 else "SINGLE"
    rows = [("MODE", f"{mid} · {mode.upper()}" + (f" · {count} targets" if count else ""))]
    return box(name, rows, PINK, width=WIDTH)


def campaign_header(mode: str, count: int, account: str = "") -> str:
    mid = "MASS" if count > 1 else "SINGLE"
    rows = [
        ("MODE", f"{mid} · {mode.upper()}" + (f" · {count} target(s)" if count else "")),
    ]
    if account:
        rows.append(("ACCOUNT", account))
    return box("CWP2SHELL", rows, PINK, width=WIDTH)

