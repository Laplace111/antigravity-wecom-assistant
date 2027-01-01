"""Network security, loopback HTTP proxy/redirect isolation, SSRF guards, log redaction, and text truncation."""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_FAKEIP_TUN_V4_NET = ipaddress.ip_network("198.18.0.0/15")


def is_fakeip_tun_ip(ip_str: str) -> bool:
    """Return True only for RFC 2544 benchmark/Fake-IP TUN addresses (198.18.0.0/15) used by Clash/Mihomo/Surge."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return isinstance(addr, ipaddress.IPv4Address) and (addr in _FAKEIP_TUN_V4_NET)

_SECRET_KV_RE = re.compile(
    r'(?i)(["\']?(?:aes_?key|wecom_bot_secret|secret|csrf_?token|x-antigravity-csrf-token|bridge_token|x-bridge-token|access_token)["\']?\s*[:=]\s*["\']?)([^"\'\s,}&]+)'
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)([^\s\"',}&]+)"
)
_URL_SECRET_PARAM_RE = re.compile(
    r"(?i)([?&](?:sig|signature|q-signature|q-ak|q-key-time|sign|auth|authkey|key|token|aes_?key|access_token|secret|response_code|x-amz-signature|x-cos-security-token)=)([^&\s\"'<>]+)"
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Forbid HTTP redirects on local RPC / bridge calls so tokens can never be redirected off-host."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects are disabled for local loopback requests",
            headers,
            fp,
        )


_LOOPBACK_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)


def build_loopback_opener() -> urllib.request.OpenerDirector:
    """Return a shared OpenerDirector with system proxies and redirects strictly disabled."""
    return _LOOPBACK_OPENER


def validate_loopback_host_port(addr: str) -> tuple[str, int] | None:
    """Validate `host:port` is strictly loopback (127.0.0.1 / localhost / [::1]) with valid port 1..65535.

    Returns `(url_host, port)` suitable for `f'http://{url_host}:{port}/...'`, or `None` if invalid.
    """
    raw = (addr or "").strip()
    if not raw or any(ch in raw for ch in ("/", "\\", "@", "?", "#", " ", "\t", "\r", "\n")):
        return None
    try:
        parsed = urllib.parse.urlsplit(f"http://{raw}")
    except ValueError:
        return None
    if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
        return None
    host = (parsed.hostname or "").strip().lower()
    if host not in LOOPBACK_HOSTS:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None or not (1 <= int(port) <= 65535):
        return None
    url_host = f"[{host}]" if ":" in host else host
    return url_host, int(port)


def urlopen_loopback(req_or_url: str | urllib.request.Request, *, timeout: float = 5.0) -> Any:
    """Open an HTTP URL strictly on loopback with system proxy and HTTP redirects disabled."""
    url = req_or_url.full_url if isinstance(req_or_url, urllib.request.Request) else str(req_or_url)
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").strip().lower()
    if parsed.scheme.lower() != "http" or host not in LOOPBACK_HOSTS:
        raise ValueError(f"Refused non-loopback local HTTP call: {parsed.scheme}://{host}")
    if getattr(urllib.request.urlopen, "__module__", "") != "urllib.request":
        return urllib.request.urlopen(req_or_url, timeout=timeout)
    return _LOOPBACK_OPENER.open(req_or_url, timeout=timeout)


def validate_ws_url(url: str) -> tuple[bool, str]:
    """Enforce wss:// for all non-loopback hosts; allow ws:// strictly on loopback for local tests."""
    raw = (url or "").strip()
    if not raw:
        return True, ""
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return False, "企业微信长连接网关地址格式无效"
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower()
    if scheme not in ("wss", "ws") or not host:
        return False, "企业微信长连接网关地址必须以 wss://（或本机回环测试 ws://）开头"
    try:
        port = parsed.port
    except ValueError:
        return False, "企业微信长连接网关地址端口格式无效"
    if port is not None and not (1 <= int(port) <= 65535):
        return False, "企业微信长连接网关地址端口超出有效范围 (1~65535)"
    if scheme == "ws" and host not in LOOPBACK_HOSTS:
        return False, "非本机回环地址禁止使用明文 ws://，请改用 wss://"
    return True, ""


def is_public_ip(ip_str: str) -> bool:
    """Return True only for globally routable public IPv4/IPv6 addresses (blocks loopback/private/link-local/metadata)."""
    try:
        addr = ipaddress.ip_address(ip_str)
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
    return bool(getattr(addr, "is_global", True))


def validate_media_download_url_syntax(
    url: str,
    *,
    allow_insecure_loopback: bool = False,
) -> tuple[bool, str, str, int]:
    """Validate scheme/host/port syntax of an inbound media download URL.

    Returns `(ok, error_msg, hostname, port)`.
    """
    raw = (url or "").strip()
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return False, "Invalid media URL", "", 0
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower()
    if not host or parsed.username or parsed.password:
        return False, "Invalid media URL: missing host or contains credentials", "", 0
    if scheme == "https":
        default_port = 443
    elif scheme == "http" and allow_insecure_loopback and host in LOOPBACK_HOSTS:
        default_port = 80
    else:
        return False, "Invalid media URL: only https:// URLs are allowed", "", 0
    try:
        port = int(parsed.port or default_port)
    except ValueError:
        return False, "Invalid media URL port", "", 0
    if not (1 <= port <= 65535):
        return False, "Invalid media URL port", "", 0
    return True, "", host, port


async def async_validate_media_download_url(
    url: str,
    *,
    allow_insecure_loopback: bool = False,
    allow_fakeip_tun: bool = False,
) -> tuple[bool, str]:
    """Validate media URL syntax AND verify resolved DNS IPs are public (SSRF defense)."""
    ok_syn, err_syn, host, port = validate_media_download_url_syntax(
        url,
        allow_insecure_loopback=allow_insecure_loopback,
    )
    if not ok_syn:
        return False, err_syn

    # Direct IP literal check first (avoids unnecessary DNS for IP literals; raw Fake-IP literals stay blocked!)
    try:
        ip_obj = ipaddress.ip_address(host)
        if allow_insecure_loopback and ip_obj.is_loopback:
            return True, ""
        if not is_public_ip(str(ip_obj)):
            return False, "Blocked media download to non-public IP address"
        return True, ""
    except ValueError:
        pass

    if allow_insecure_loopback and host in LOOPBACK_HOSTS:
        return True, ""

    try:
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return False, "Failed to resolve media download host"

    if not infos:
        return False, "Media download host resolved to no addresses"

    for info in infos:
        sockaddr = info[4]
        ip_str = str(sockaddr[0]) if sockaddr else ""
        if is_public_ip(ip_str):
            continue
        if allow_fakeip_tun and is_fakeip_tun_ip(ip_str):
            continue
        return False, "Blocked media download resolving to private/internal IP address"

    return True, ""


def create_ssrf_safe_connector(
    *,
    allow_insecure_loopback: bool = False,
    allow_fakeip_tun: bool = False,
    limit: int = 10,
) -> Any:
    """Create an aiohttp.TCPConnector whose DNS resolver enforces SSRF public-IP checks inline (eliminates DNS rebinding TOCTOU)."""
    import aiohttp
    from aiohttp.abc import AbstractResolver

    class _SSRFSafeResolver(AbstractResolver):
        async def resolve(
            self,
            host: str,
            port: int = 0,
            family: int = socket.AF_UNSPEC,
        ) -> list[dict[str, Any]]:
            host_clean = (host or "").strip().lower()
            if not host_clean:
                raise OSError("Empty hostname in SSRF-safe resolver")
            # Direct IP literal check (raw Fake-IP literals remain blocked)
            is_ip_literal = False
            try:
                ip_obj = ipaddress.ip_address(host_clean)
                is_ip_literal = True
                if not ((allow_insecure_loopback and ip_obj.is_loopback) or is_public_ip(str(ip_obj))):
                    raise OSError("Blocked media download to non-public IP address")
            except ValueError:
                pass

            loop = asyncio.get_running_loop()
            infos = await loop.getaddrinfo(
                host_clean,
                port,
                family=family,
                type=socket.SOCK_STREAM,
                proto=socket.IPPROTO_TCP,
            )
            if not infos:
                raise OSError("Media download host resolved to no addresses")

            hosts: list[dict[str, Any]] = []
            for fam, _socktype, proto, _canon, sockaddr in infos:
                ip_str = str(sockaddr[0]) if sockaddr else ""
                if not ip_str:
                    continue
                if allow_insecure_loopback and (host_clean in LOOPBACK_HOSTS or ip_str in LOOPBACK_HOSTS):
                    pass
                elif is_public_ip(ip_str):
                    pass
                elif (not is_ip_literal) and allow_fakeip_tun and is_fakeip_tun_ip(ip_str):
                    pass
                else:
                    raise OSError("Blocked media download resolving to private/internal IP address")
                hosts.append(
                    {
                        "hostname": host_clean,
                        "host": ip_str,
                        "port": int(sockaddr[1]) if len(sockaddr) > 1 else int(port),
                        "family": fam,
                        "proto": proto,
                        "flags": socket.AI_NUMERICHOST,
                    }
                )
            if not hosts:
                raise OSError("Media download host resolved to no valid public addresses")
            return hosts

        async def close(self) -> None:
            return None

    return aiohttp.TCPConnector(resolver=_SSRFSafeResolver(), limit=limit)


def _sanitize_utf8_for_truncation(text: Any) -> str:
    s = str(text or "")
    if not s:
        return ""
    try:
        s.encode("utf-8")
        return s
    except UnicodeEncodeError:
        return s.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def redact_secrets(text: str) -> str:
    """Redact credentials, AES keys, CSRF/bridge tokens, Authorization headers, and signed URL query tokens from diagnostic logs."""
    s = str(text or "")
    if not s:
        return ""
    s = _SECRET_KV_RE.sub(r"\1***", s)
    s = _AUTH_HEADER_RE.sub(r"\1***", s)
    s = _URL_SECRET_PARAM_RE.sub(r"\1***", s)
    return s


def truncate_utf8_bytes(text: str, max_bytes: int, suffix: str = "") -> str:
    """Truncate text cleanly on UTF-8 character boundaries so UTF-8 byte length <= max_bytes (surrogate-safe)."""
    s = _sanitize_utf8_for_truncation(text)
    if max_bytes <= 0 or not s:
        return ""
    if len(s.encode("utf-8")) <= max_bytes:
        return s
    suf = _sanitize_utf8_for_truncation(suffix)
    suf_bytes = len(suf.encode("utf-8"))
    if suf_bytes >= max_bytes:
        suf = ""
        suf_bytes = 0
    budget = max_bytes - suf_bytes
    out: list[str] = []
    used = 0
    for ch in s:
        ch_len = len(ch.encode("utf-8"))
        if used + ch_len > budget:
            break
        out.append(ch)
        used += ch_len
    return "".join(out) + suf


def truncate_utf16_units(text: str, max_units: int) -> str:
    """Truncate text cleanly so UTF-16 code units <= max_units (never splits surrogate pairs, strips NUL)."""
    if max_units <= 0 or not text:
        return ""
    s = str(text).replace("\x00", "")
    out: list[str] = []
    used = 0
    for ch in s:
        units = 2 if ord(ch) > 0xFFFF else 1
        if used + units > max_units:
            break
        out.append(ch)
        used += units
    return "".join(out)
