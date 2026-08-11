from __future__ import annotations

import hmac
import ipaddress
from typing import Any

from ntshield_redteam.config import Settings
from ntshield_redteam.scan_profiles import ScanProfile
from ntshield_redteam.schemas import (
    PlannedAction,
    PolicyDecision,
    ScanLevel,
    ScanPlan,
    ScanRequest,
)


class PolicyEngine:
    """Deny-by-default policy for an authorized, isolated lab."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.networks = [ipaddress.ip_network(cidr, strict=False) for cidr in settings.allowed_cidrs]

    def evaluate(
        self,
        action: PlannedAction,
        approval_code: str | None,
        *,
        dry_run: bool = True,
    ) -> PolicyDecision:
        common = self._evaluate_common_target(action.target_ip)
        if common is not None:
            return common

        if not dry_run:
            insecure_secrets = self.settings.insecure_secret_names()
            if insecure_secrets:
                return PolicyDecision(
                    allowed=False,
                    code="insecure_control_secrets",
                    reason=(
                        "active execution is disabled until placeholder control secrets are replaced: "
                        + ", ".join(insecure_secrets)
                    ),
                    requires_approval=action.requires_approval,
                )

        if action.requires_approval and not self._approved(approval_code):
            return PolicyDecision(
                allowed=False,
                code="approval_required",
                reason="human approval is required",
                requires_approval=True,
            )

        return PolicyDecision(
            allowed=True,
            code="action_allowed",
            reason="action is catalogued and target is inside the lab scope",
            requires_approval=action.requires_approval,
        )

    def evaluate_scan(
        self,
        *,
        request: ScanRequest,
        profile: ScanProfile,
        plan: ScanPlan,
    ) -> PolicyDecision:
        common = self._evaluate_common_target(str(request.target_ip))
        if common is not None:
            return common

        if int(request.level) > self.settings.max_scan_level:
            return PolicyDecision(
                allowed=False,
                code="scan_level_above_configured_maximum",
                reason=(
                    f"scan level {int(request.level)} exceeds configured maximum "
                    f"{self.settings.max_scan_level}"
                ),
                requires_approval=profile.requires_approval,
                effective_limits=self._limits(plan),
            )

        if request.level == ScanLevel.VALIDATION and not self.settings.enable_validation:
            return PolicyDecision(
                allowed=False,
                code="validation_disabled",
                reason="controlled validation is disabled by configuration",
                requires_approval=True,
                effective_limits=self._limits(plan),
            )

        if request.level == ScanLevel.FULL_SURFACE:
            if not self.settings.enable_level5:
                return PolicyDecision(
                    allowed=False,
                    code="level5_disabled",
                    reason="Level 5 full-surface scanning is disabled by configuration",
                    requires_approval=True,
                    effective_limits=self._limits(plan),
                )
            if request.level5_acknowledgement != "AUTHORIZED_LAB_FULL_SCAN":
                return PolicyDecision(
                    allowed=False,
                    code="level5_acknowledgement_required",
                    reason="Level 5 requires the explicit authorized-lab acknowledgement",
                    requires_approval=True,
                    effective_limits=self._limits(plan),
                )

        if request.ports is not None and len(request.ports) > profile.max_custom_ports:
            return PolicyDecision(
                allowed=False,
                code="custom_port_budget_exceeded",
                reason=(
                    f"custom port count {len(request.ports)} exceeds the profile limit "
                    f"{profile.max_custom_ports}"
                ),
                requires_approval=profile.requires_approval,
                effective_limits=self._limits(plan),
            )

        if request.dry_run:
            reason = "dry-run plan is allowed; no target connection will be made"
            if profile.requires_approval:
                reason += " and approval is still required for active execution"
            return PolicyDecision(
                allowed=True,
                code="dry_run_allowed",
                reason=reason,
                requires_approval=profile.requires_approval,
                effective_limits=self._limits(plan),
            )

        insecure_secrets = self.settings.insecure_secret_names()
        if insecure_secrets:
            return PolicyDecision(
                allowed=False,
                code="insecure_control_secrets",
                reason=(
                    "active scanning is disabled until placeholder control secrets are replaced: "
                    + ", ".join(insecure_secrets)
                ),
                requires_approval=profile.requires_approval,
                effective_limits=self._limits(plan),
            )

        if profile.requires_authorization_ref and not request.authorization_ref:
            return PolicyDecision(
                allowed=False,
                code="authorization_reference_required",
                reason="this scan level requires an authorization/change-ticket reference",
                requires_approval=profile.requires_approval,
                effective_limits=self._limits(plan),
            )

        if profile.requires_approval and not self._approved(request.approval_code):
            return PolicyDecision(
                allowed=False,
                code="approval_required",
                reason="valid human approval is required for active execution at this scan level",
                requires_approval=True,
                effective_limits=self._limits(plan),
            )

        return PolicyDecision(
            allowed=True,
            code="scan_allowed",
            reason="scan profile and target are inside the configured authorized lab scope",
            requires_approval=profile.requires_approval,
            effective_limits=self._limits(plan),
        )

    def _evaluate_common_target(self, target_ip: str) -> PolicyDecision | None:
        if self.settings.env.lower() != "lab":
            return PolicyDecision(
                allowed=False,
                code="environment_not_lab",
                reason="environment is not lab",
            )

        if self.settings.kill_switch_active():
            return PolicyDecision(
                allowed=False,
                code="kill_switch_active",
                reason="global kill switch is active",
            )

        try:
            target = ipaddress.ip_address(target_ip)
        except ValueError:
            return PolicyDecision(
                allowed=False,
                code="invalid_target",
                reason="target is not a valid IP address",
            )

        if not target.is_private:
            return PolicyDecision(
                allowed=False,
                code="public_target_forbidden",
                reason="public targets are forbidden",
            )

        if target.is_multicast or target.is_unspecified or target.is_link_local:
            return PolicyDecision(
                allowed=False,
                code="special_target_forbidden",
                reason="multicast, unspecified and link-local targets are forbidden",
            )

        if not any(
            network.version == target.version and target in network for network in self.networks
        ):
            return PolicyDecision(
                allowed=False,
                code="target_outside_allowlist",
                reason="target is outside the allowlisted lab CIDRs",
            )

        return None

    def _approved(self, approval_code: str | None) -> bool:
        return bool(
            approval_code
            and hmac.compare_digest(approval_code, self.settings.approval_secret)
        )

    @staticmethod
    def _limits(plan: ScanPlan) -> dict[str, Any]:
        return {
            "level": int(plan.level),
            "port_count": plan.port_count,
            "max_concurrency": plan.max_concurrency,
            "max_duration_seconds": plan.max_duration_seconds,
            "request_budget": plan.request_budget,
        }
