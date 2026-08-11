from __future__ import annotations

import hmac
import ipaddress

from ntshield_redteam.config import Settings
from ntshield_redteam.scan_profiles import ScanProfileDefinition
from ntshield_redteam.schemas import PlannedAction, PolicyDecision, ScanProfileName, ScanRequest


class PolicyEngine:
    """Deny-by-default policy for an authorized, isolated lab."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.networks = [
            ipaddress.ip_network(cidr, strict=False) for cidr in settings.allowed_cidrs
        ]

    def _scope_denial(self, target_ip: str) -> str | None:
        if self.settings.env.lower() != "lab":
            return "environment is not lab"

        if self.settings.kill_switch:
            return "global kill switch is active"

        target = ipaddress.ip_address(target_ip)
        if (
            target.is_multicast
            or target.is_unspecified
            or target.is_reserved
            or target.is_link_local
        ):
            return "special-use, link-local, multicast and unspecified targets are forbidden"

        if target.is_loopback and not self.settings.allow_loopback_targets:
            return "loopback targets are disabled by policy"

        if not target.is_private and not target.is_loopback:
            return "public targets are forbidden"

        if not any(target in network for network in self.networks):
            return "target is outside the allowlisted lab CIDRs"

        return None

    def _approved(self, approval_code: str | None) -> bool:
        return bool(
            approval_code
            and hmac.compare_digest(approval_code, self.settings.approval_secret)
        )

    def evaluate(self, action: PlannedAction, approval_code: str | None) -> PolicyDecision:
        denial = self._scope_denial(action.target_ip)
        if denial:
            return PolicyDecision(allowed=False, reason=denial)

        if action.requires_approval and not self._approved(approval_code):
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

    def evaluate_scan(
        self,
        request: ScanRequest,
        profile: ScanProfileDefinition,
    ) -> PolicyDecision:
        target_ip = str(request.target_ip)
        constraints = {
            "profile": profile.name.value,
            "level": profile.level,
            "port_count": profile.port_count,
            "concurrency_cap": min(profile.concurrency, self.settings.scan_max_concurrency),
            "max_followup_ports": min(
                profile.max_followup_ports,
                self.settings.scan_max_followup_ports,
            ),
            "public_targets": "deny",
            "arbitrary_shell": "deny",
            "exploit_payloads": "deny",
        }

        denial = self._scope_denial(target_ip)
        if denial:
            return PolicyDecision(
                allowed=False,
                reason=denial,
                requires_approval=profile.requires_approval,
                constraints=constraints,
            )

        if request.dry_run or profile.name == ScanProfileName.PASSIVE:
            return PolicyDecision(
                allowed=True,
                reason="dry-run plan is allowed; no network packets will be sent",
                requires_approval=profile.requires_approval,
                constraints=constraints,
            )

        if not request.authorized:
            return PolicyDecision(
                allowed=False,
                reason="live scan requires authorized=true from the operator",
                requires_approval=profile.requires_approval,
                constraints=constraints,
            )

        if profile.level >= 3 and not request.authorization_ref:
            return PolicyDecision(
                allowed=False,
                reason="deep and exhaustive live scans require an authorization_ref",
                requires_approval=True,
                constraints=constraints,
            )

        if profile.requires_exhaustive_enable and not self.settings.scan_enable_exhaustive:
            return PolicyDecision(
                allowed=False,
                reason=(
                    "exhaustive live scans are disabled; set "
                    "NTSHIELD_SCAN_ENABLE_EXHAUSTIVE=true in the isolated lab"
                ),
                requires_approval=True,
                constraints=constraints,
            )

        if profile.requires_approval and not self._approved(request.approval_code):
            return PolicyDecision(
                allowed=False,
                reason="human approval is required for this live scan profile",
                requires_approval=True,
                constraints=constraints,
            )

        return PolicyDecision(
            allowed=True,
            reason="live scan is authorized, approved when required, and inside the lab scope",
            requires_approval=profile.requires_approval,
            constraints=constraints,
        )
