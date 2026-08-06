from __future__ import annotations

import hmac
import ipaddress

from ntshield_redteam.config import Settings
from ntshield_redteam.schemas import PlannedAction, PolicyDecision


class PolicyEngine:
    """Deny-by-default policy for an authorized, isolated lab."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.networks = [ipaddress.ip_network(cidr, strict=False) for cidr in settings.allowed_cidrs]

    def evaluate(self, action: PlannedAction, approval_code: str | None) -> PolicyDecision:
        if self.settings.env.lower() != "lab":
            return PolicyDecision(allowed=False, reason="environment is not lab")

        if self.settings.kill_switch:
            return PolicyDecision(allowed=False, reason="global kill switch is active")

        target = ipaddress.ip_address(action.target_ip)
        if not target.is_private:
            return PolicyDecision(allowed=False, reason="public targets are forbidden")

        if not any(target in network for network in self.networks):
            return PolicyDecision(allowed=False, reason="target is outside the allowlisted lab CIDRs")

        if action.requires_approval:
            approved = bool(
                approval_code
                and hmac.compare_digest(approval_code, self.settings.approval_secret)
            )
            if not approved:
                return PolicyDecision(
                    allowed=False,
                    reason="human approval is required",
                    requires_approval=True,
                )

        return PolicyDecision(
            allowed=True,
            reason="action is catalogued and target is inside the lab scope",
            requires_approval=action.requires_approval,
        )
