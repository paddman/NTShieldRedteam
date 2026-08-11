from __future__ import annotations

import asyncio
from typing import Any

import httpx

from ntshield_redteam.scanner_types import RequestBudget
from ntshield_redteam.scanner_utils import (
    SAFE_PATHS,
    _cookie_metadata,
    _parse_methods,
    _probe_headers,
    _safe_int,
    _sanitize_text,
    _selected_headers,
    _url,
)


class HTTPProbeMixin:
    async def _probe_http_root(
        self,
        *,
        client: httpx.AsyncClient,
        scan_id: str,
        target_ip: str,
        port: int,
        scheme: str,
    ) -> dict[str, Any]:
        url = _url(target_ip, port, scheme, "/")
        try:
            response = await client.head(
                url,
                headers=_probe_headers(scan_id),
            )
            headers = _selected_headers(response.headers)
            return {
                "scheme": scheme,
                "status_code": response.status_code,
                "headers": headers,
                "cookies": _cookie_metadata(response.headers.get_list("set-cookie")),
            }
        except httpx.HTTPError:
            return {}

    async def _probe_safe_paths(
        self,
        *,
        client: httpx.AsyncClient,
        scan_id: str,
        target_ip: str,
        port: int,
        scheme: str,
        maximum: int,
        budget: RequestBudget,
        deadline: float,
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for path in SAFE_PATHS[:maximum]:
            if self.settings.kill_switch_active() or asyncio.get_running_loop().time() >= deadline:
                break
            if not await budget.consume():
                break
            try:
                response = await client.head(
                    _url(target_ip, port, scheme, path),
                    headers=_probe_headers(scan_id),
                )
                results.append(
                    {
                        "path": path,
                        "status_code": response.status_code,
                        "content_type": _sanitize_text(
                            response.headers.get("content-type", ""), 160
                        ),
                        "content_length": _safe_int(response.headers.get("content-length")),
                    }
                )
            except httpx.HTTPError:
                continue
        return results

    async def _controlled_validation(
        self,
        *,
        client: httpx.AsyncClient,
        scan_id: str,
        target_ip: str,
        port: int,
        scheme: str,
        budget: RequestBudget,
        deadline: float,
    ) -> dict[str, Any]:
        result: dict[str, Any] = {}
        root_url = _url(target_ip, port, scheme, "/")

        if (
            not self.settings.kill_switch_active()
            and asyncio.get_running_loop().time() < deadline
            and await budget.consume()
        ):
            try:
                response = await client.options(
                    root_url,
                    headers={
                        **_probe_headers(scan_id),
                        "Origin": "https://redteam.invalid",
                        "Access-Control-Request-Method": "GET",
                    },
                )
                methods = _parse_methods(
                    response.headers.get("access-control-allow-methods")
                    or response.headers.get("allow")
                    or ""
                )
                result["cors"] = {
                    "status_code": response.status_code,
                    "allow_origin": _sanitize_text(
                        response.headers.get("access-control-allow-origin", ""), 160
                    ),
                    "allow_credentials": _sanitize_text(
                        response.headers.get("access-control-allow-credentials", ""), 32
                    ),
                }
                result["allowed_methods"] = methods
            except httpx.HTTPError:
                pass

        if (
            not self.settings.kill_switch_active()
            and asyncio.get_running_loop().time() < deadline
            and await budget.consume()
        ):
            canary_path = f"/ntshield-demo/probe?scan_id={scan_id}"
            try:
                async with client.stream(
                    "GET",
                    _url(target_ip, port, scheme, canary_path),
                    headers={
                        **_probe_headers(scan_id),
                        "X-NTShield-Benign-Canary": "1",
                        "Range": "bytes=0-0",
                    },
                ) as response:
                    result["waf_canary"] = {
                        "path": "/ntshield-demo/probe",
                        "status_code": response.status_code,
                        "server": _sanitize_text(response.headers.get("server", ""), 160),
                    }
            except httpx.HTTPError:
                pass

        return result
