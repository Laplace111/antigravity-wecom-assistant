"""Shared localhost HTTP bridge client (proxy-bypassed, redirect-disabled) for app, hooks, and send_file."""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from config_store import get_or_create_bridge_token, sanitize_utf8_text
from net_utils import urlopen_loopback

MAX_BRIDGE_RESPONSE_BYTES = 2 * 1024 * 1024


def get_json_loopback(port: int, path: str, *, timeout: float = 1.5) -> tuple[bool, int, dict[str, Any], str]:
    """Perform a proxy-bypassed GET request to 127.0.0.1:<port><path>."""
    url = f"http://127.0.0.1:{int(port)}{path}"
    try:
        with urlopen_loopback(url, timeout=timeout) as resp:
            raw = resp.read(MAX_BRIDGE_RESPONSE_BYTES).decode("utf-8", errors="replace")
            data = json.loads(raw) if raw.strip() else {"ok": True}
            if not isinstance(data, dict):
                data = {"ok": True, "detail": str(data)}
            return 200 <= resp.status < 300, int(resp.status), data, ""
    except urllib.error.HTTPError as exc:
        err_raw = ""
        try:
            err_raw = exc.read(65536).decode("utf-8", errors="replace")
        except Exception:
            pass
        finally:
            try:
                exc.close()
            except Exception:
                pass
        parsed: dict[str, Any] = {}
        if err_raw.strip():
            try:
                obj = json.loads(err_raw)
                if isinstance(obj, dict):
                    parsed = obj
            except json.JSONDecodeError:
                pass
        return False, int(exc.code), parsed, str(exc.reason or f"HTTP {exc.code}")
    except Exception as exc:
        return False, 0, {}, str(exc)


def post_json_loopback(
    port: int,
    path: str,
    payload: dict[str, Any],
    *,
    timeout: float = 2.0,
    token: str | None = None,
) -> tuple[bool, int, dict[str, Any], str]:
    """Perform an authenticated, proxy-bypassed POST JSON request to 127.0.0.1:<port><path>."""
    url = f"http://127.0.0.1:{int(port)}{path}"
    tok = token if token is not None else get_or_create_bridge_token()
    data = sanitize_utf8_text(json.dumps(payload, ensure_ascii=False)).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "X-Bridge-Token": tok,
        },
    )
    try:
        with urlopen_loopback(req, timeout=timeout) as resp:
            raw = resp.read(MAX_BRIDGE_RESPONSE_BYTES).decode("utf-8", errors="replace")
            parsed = json.loads(raw) if raw.strip() else {"ok": True}
            if not isinstance(parsed, dict):
                parsed = {"ok": True, "detail": str(parsed)}
            return 200 <= resp.status < 300, int(resp.status), parsed, ""
    except urllib.error.HTTPError as exc:
        err_raw = ""
        try:
            err_raw = exc.read(65536).decode("utf-8", errors="replace")
        except Exception:
            pass
        finally:
            try:
                exc.close()
            except Exception:
                pass
        parsed = {}
        if err_raw.strip():
            try:
                obj = json.loads(err_raw)
                if isinstance(obj, dict):
                    parsed = obj
            except json.JSONDecodeError:
                pass
        return False, int(exc.code), parsed, str(exc.reason or f"HTTP {exc.code}")
    except Exception as exc:
        return False, 0, {}, str(exc)
