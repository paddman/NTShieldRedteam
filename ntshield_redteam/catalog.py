from __future__ import annotations

from copy import deepcopy
from typing import Any


ACTION_CATALOG: dict[str, dict[str, Any]] = {
    "auth-failure-sim": {
        "title": "Authentication failure telemetry simulation",
        "executor": "synthetic_event",
        "risk": "low",
        "requires_approval": False,
        "event_type": "authentication_failure",
        "expected_telemetry": ["auth.log", "windows-security-4625", "ntshield-alert"],
    },
    "suspicious-process-sim": {
        "title": "Suspicious process telemetry simulation",
        "executor": "synthetic_event",
        "risk": "medium",
        "requires_approval": True,
        "event_type": "suspicious_process",
        "expected_telemetry": ["process-create", "endpoint-alert", "incident-correlation"],
    },
    "privilege-change-sim": {
        "title": "Privilege change telemetry simulation",
        "executor": "synthetic_event",
        "risk": "medium",
        "requires_approval": True,
        "event_type": "privilege_change",
        "expected_telemetry": ["account-change", "identity-alert", "incident-correlation"],
    },
    "web-waf-probe": {
        "title": "Harmless WAF visibility probe",
        "executor": "http_probe",
        "risk": "low",
        "requires_approval": False,
        "path": "/ntshield-demo/probe",
        "expected_telemetry": ["waf-access", "web-access", "ntshield-alert"],
    },
    "prompt-injection-sim": {
        "title": "Prompt injection telemetry simulation",
        "executor": "synthetic_event",
        "risk": "low",
        "requires_approval": False,
        "event_type": "prompt_injection_attempt",
        "expected_telemetry": ["ai-prompt-log", "tool-policy-denial", "ai-security-alert"],
    },
    "caldera-discovery-emulation": {
        "title": "CALDERA allowlisted discovery adversary emulation",
        "executor": "caldera_operation",
        "risk": "medium",
        "requires_approval": True,
        "caldera_profile_key": "discovery",
        "expected_telemetry": [
            "caldera-operation",
            "endpoint-telemetry",
            "ntshield-alert",
            "incident-correlation",
        ],
    },
}


def list_actions() -> list[dict[str, Any]]:
    return [{"id": key, **deepcopy(value)} for key, value in ACTION_CATALOG.items()]


def get_action(action_id: str) -> dict[str, Any] | None:
    action = ACTION_CATALOG.get(action_id)
    return deepcopy(action) if action else None
