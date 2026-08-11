from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from ntshield_redteam.scanner_utils import _sanitize_text


class TLSProbeMixin:
    async def _probe_tls(
        self, *, target_ip: str, port: int, timeout_seconds: float
    ) -> dict[str, Any]:
        family = socket.AF_INET6 if ipaddress.ip_address(target_ip).version == 6 else socket.AF_INET
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.set_alpn_protocols(["h2", "http/1.1"])
        writer: asyncio.StreamWriter | None = None
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    target_ip,
                    port,
                    family=family,
                    ssl=context,
                    server_hostname=None,
                ),
                timeout=timeout_seconds,
            )
            ssl_object: ssl.SSLObject | None = writer.get_extra_info("ssl_object")
            if ssl_object is None:
                return {"negotiated": False, "error": "missing-ssl-object"}

            result: dict[str, Any] = {
                "negotiated": True,
                "version": ssl_object.version(),
                "cipher": (ssl_object.cipher() or (None,))[0],
                "alpn": ssl_object.selected_alpn_protocol(),
                "verification": "not-performed-lab-metadata-only",
            }
            der = ssl_object.getpeercert(binary_form=True)
            if der:
                cert = x509.load_der_x509_certificate(der)
                not_after = getattr(cert, "not_valid_after_utc", None)
                not_before = getattr(cert, "not_valid_before_utc", None)
                if not_after is None:
                    not_after = cert.not_valid_after.replace(tzinfo=UTC)
                if not_before is None:
                    not_before = cert.not_valid_before.replace(tzinfo=UTC)
                now = datetime.now(UTC)
                result.update(
                    {
                        "subject": _sanitize_text(cert.subject.rfc4514_string(), 512),
                        "issuer": _sanitize_text(cert.issuer.rfc4514_string(), 512),
                        "serial_number": format(cert.serial_number, "x")[:128],
                        "not_before": not_before.isoformat(),
                        "not_after": not_after.isoformat(),
                        "days_remaining": int((not_after - now).total_seconds() // 86_400),
                        "self_signed": cert.subject == cert.issuer,
                        "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
                    }
                )
            return result
        except (OSError, TimeoutError, ssl.SSLError, ValueError) as exc:
            return {"negotiated": False, "error": type(exc).__name__}
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
