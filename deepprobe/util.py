"""Small helpers shared by the runner, engines and reports."""

from __future__ import annotations

import ipaddress
import logging
import re
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Iterable, List, Optional, Sequence

log = logging.getLogger("deepprobe")


def now_iso() -> str:
    """UTC timestamp like 2026-12-06T01:23:45Z."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def s(value: Any) -> str:
    """Render a Volatility JSON value as a stripped string ('' for null)."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "True" if value else "False"
    return str(value).strip()


def to_int(value: Any) -> Optional[int]:
    """Parse ints, hex strings ('0x1fffff') and numeric strings; None if not a number."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if not text:
        return None
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return None


def hexs(value: Any) -> str:
    """Format an address/mask as 0x… (Volatility JSON gives plain ints)."""
    n = to_int(value)
    return hex(n) if n is not None else s(value)


def truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return s(value).lower() in ("true", "1", "yes")


@lru_cache(maxsize=512)
def _compile(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.IGNORECASE)


def compile_regex_list(patterns: Sequence[str] | None) -> Optional[re.Pattern]:
    """
    Combine a list of *regular expressions* into one case-insensitive pattern.

    detections.yaml path lists such as ``\\\\users\\\\[^\\\\]+\\\\downloads\\\\`` are
    regexes; the old code escaped them, so they never matched.  Inline flags such
    as ``(?i)`` are stripped because the combined pattern is already
    case-insensitive and Python 3.11+ rejects global flags mid-pattern.
    """
    if not patterns:
        return None
    parts = []
    for p in patterns:
        p = str(p)
        p = re.sub(r"^\(\?[aiLmsux]+\)", "", p)
        try:
            re.compile(p)
        except re.error:
            p = re.escape(p)  # treat an invalid regex as a literal string
        parts.append(f"(?:{p})")
    return _compile("|".join(parts))


def compile_literal_list(words: Sequence[str] | None) -> Optional[re.Pattern]:
    """Combine plain substrings (keywords, names) into one case-insensitive pattern."""
    if not words:
        return None
    return _compile("|".join(re.escape(str(w)) for w in words))


def safe_regex(pattern: str | None) -> Optional[re.Pattern]:
    """Compile a user-supplied regex, moving a leading (?i) to the flags."""
    if not pattern:
        return None
    pattern = re.sub(r"^\(\?[aiLmsux]+\)", "", str(pattern))
    return _compile(pattern)


def in_cidrs(ip: str, cidrs: Iterable[str]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for block in cidrs or []:
        try:
            if addr in ipaddress.ip_network(str(block), strict=False):
                return True
        except ValueError:
            continue
    return False


_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "0.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32", "::1/128", "::/128", "fc00::/7", "fe80::/10", "ff00::/8")]


def is_external_ip(ip: str) -> bool:
    """True for addresses outside internal/loopback/link-local/multicast space."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return not any(a in n for n in _INTERNAL_NETS if n.version == a.version)


def basename(path: str) -> str:
    return re.split(r"[\\/]", s(path))[-1] if path else ""


def name_matches(name: str, allowed: Iterable[str]) -> bool:
    """
    Case-insensitive process-name match that tolerates EPROCESS.ImageFileName
    truncation (Windows keeps only the first 14 characters).
    """
    n = s(name).lower()
    if not n:
        return False
    for a in allowed:
        a = s(a).lower()
        if n == a or (len(n) >= 14 and a.startswith(n)):
            return True
    return False


def normalize_win_path(path: str) -> str:
    """'\\SystemRoot\\System32\\x' and '\\??\\C:\\…' -> 'C:\\Windows\\System32\\x' / 'C:\\…'."""
    p = s(path)
    if p.startswith("\\??\\"):
        p = p[4:]
    if p.lower().startswith("\\systemroot\\"):
        p = "C:\\Windows\\" + p[len("\\SystemRoot\\"):]
    return p


def first_token(cmdline: str) -> str:
    """Executable path from a command line ('"C:\\a b\\x.exe" -y' -> C:\\a b\\x.exe)."""
    c = s(cmdline)
    if not c:
        return ""
    if c.startswith('"'):
        end = c.find('"', 1)
        return c[1:end] if end > 0 else c[1:]
    return c.split()[0]


def hexdump_to_ascii(hexdump: str) -> str:
    """Turn Volatility's '4d 5a 90 00 …' hexdump into printable text for keyword search."""
    out = []
    for tok in s(hexdump).split():
        try:
            b = int(tok, 16)
        except ValueError:
            continue
        out.append(chr(b) if 32 <= b < 127 else ".")
    return "".join(out)


def unique(items: List[dict], keys: Sequence[str]) -> List[dict]:
    seen, out = set(), []
    for it in items:
        k = tuple(s(it.get(x)) for x in keys)
        if k not in seen:
            seen.add(k)
            out.append(it)
    return out
