from __future__ import annotations

import ipaddress
import re
from typing import Any

import httpx


SAFE_PATHS: tuple[str, ...] = (
    "/robots.txt",
    "/.well-known/security.txt",
    "/openapi.json",
    "/swagger.json",
    "/metrics",
    "/actuator/health",
    "/server-status",
    "/ntshield-demo/probe",
)

HEADER_ALLOWLIST: tuple[str, ...] = (
    "server",
    "date",
    "content-type",
    "content-length",
    "location",
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-methods",
    "allow",
    "www-authenticate",
)


def _probe_headers(scan_id: str) -> dict[str, str]:
    return {
        "User-Agent": "NTShield-RedTeam-Lab/0.2",
        "X-NTShield-Scan-ID": scan_id,
        "Accept": "*/*",
        "Connection": "close",
    }


def _url(target_ip: str, port: int, scheme: str, path: str) -> str:
    host = f"[{target_ip}]" if ipaddress.ip_address(target_ip).version == 6 else target_ip
    return f"{scheme}://{host}:{port}{path}"


def _sanitize_text(value: str, maximum: int) -> str:
    value = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", value)
    value = " ".join(value.split())
    return value[:maximum]


def _selected_headers(headers: httpx.Headers) -> dict[str, str]:
    selected: dict[str, str] = {}
    for name in HEADER_ALLOWLIST:
        value = headers.get(name)
        if value is not None:
            selected[name] = _sanitize_text(value, 512)
    return selected


def _cookie_metadata(raw_cookies: list[str]) -> list[dict[str, Any]]:
    cookies: list[dict[str, Any]] = []
    for raw in raw_cookies[:20]:
        pieces = [piece.strip() for piece in raw.split(";") if piece.strip()]
        if not pieces:
            continue
        name = pieces[0].split("=", 1)[0].strip()[:80] or "cookie"
        attributes = [piece.lower() for piece in pieces[1:]]
        same_site: str | None = None
        for attribute in attributes:
            if attribute.startswith("samesite="):
                same_site = attribute.split("=", 1)[1].strip()[:16]
        cookies.append(
            {
                "name": name,
                "secure": any(attribute == "secure" for attribute in attributes),
                "httponly": any(attribute == "httponly" for attribute in attributes),
                "samesite": same_site,
            }
        )
    return cookies


def _parse_methods(value: str) -> list[str]:
    methods = {method.strip().upper() for method in value.split(",") if method.strip()}
    return sorted(methods)


def _safe_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        parsed = int(value)
    except ValueError:
        return None
    return parsed if parsed >= 0 else None
