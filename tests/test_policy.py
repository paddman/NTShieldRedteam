from ntshield_redteam.config import Settings
from ntshield_redteam.policy import PolicyEngine
from ntshield_redteam.schemas import PlannedAction, Risk


def action(target: str, approval: bool = False) -> PlannedAction:
    return PlannedAction(
        action_id="auth-failure-sim",
        target_ip=target,
        risk=Risk.MEDIUM if approval else Risk.LOW,
        requires_approval=approval,
        parameters={"executor": "synthetic_event"},
    )


def settings(**overrides) -> Settings:
    defaults = {
        "env": "lab",
        "allowed_cidrs": ["10.77.0.0/16"],
        "approval_secret": "secret",
        "llm_enabled": False,
        "scan_audit_enabled": False,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_allows_private_allowlisted_target() -> None:
    decision = PolicyEngine(settings()).evaluate(action("10.77.2.3"), None)
    assert decision.allowed is True


def test_blocks_public_target() -> None:
    decision = PolicyEngine(settings()).evaluate(action("8.8.8.8"), None)
    assert decision.allowed is False
    assert "public" in decision.reason


def test_blocks_private_target_outside_scope() -> None:
    decision = PolicyEngine(settings()).evaluate(action("192.168.1.5"), None)
    assert decision.allowed is False
    assert "allowlisted" in decision.reason


def test_requires_valid_human_approval() -> None:
    engine = PolicyEngine(settings())
    denied = engine.evaluate(action("10.77.2.3", approval=True), None)
    allowed = engine.evaluate(action("10.77.2.3", approval=True), "secret")
    assert denied.allowed is False
    assert denied.requires_approval is True
    assert allowed.allowed is True


def test_kill_switch_blocks_everything() -> None:
    decision = PolicyEngine(settings(kill_switch=True)).evaluate(action("10.77.2.3"), None)
    assert decision.allowed is False
    assert "kill switch" in decision.reason
