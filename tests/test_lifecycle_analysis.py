import pytest

from ntshield_redteam.lifecycle import (
    build_mitre_coverage,
    sanitize_caldera_report,
    verify_cleanup,
)


def sample_report() -> dict:
    return {
        "name": "demo",
        "facts": [{"trait": "secret", "value": "do-not-store"}],
        "host_group": [
            {
                "paw": "agent-1",
                "group": "ntshield-demo",
                "host": "lab-win",
                "platform": "windows",
                "username": "Administrator",
                "location": "C:/sensitive/path",
            }
        ],
        "adversary": {
            "adversary_id": "adv-1",
            "name": "Discovery",
            "atomic_ordering": ["ability-1", "ability-2"],
        },
        "steps": {
            "agent-1": {
                "steps": [
                    {
                        "link_id": "link-1",
                        "ability_id": "ability-1",
                        "command": "whoami /all",
                        "plaintext_command": "whoami /all",
                        "output": "sensitive output",
                        "status": 0,
                        "run": "2026-08-06T00:00:00Z",
                        "name": "Account discovery",
                        "attack": {
                            "technique_id": "T1087",
                            "technique_name": "Account Discovery",
                            "tactic": "discovery",
                        },
                    }
                ]
            }
        },
        "skipped_abilities": [
            {"agent-1": [{"ability_id": "ability-2", "reason": "Platform not available"}]}
        ],
    }


def test_sanitize_report_removes_active_content_and_secrets() -> None:
    sanitized = sanitize_caldera_report(sample_report())
    payload = str(sanitized)
    assert "whoami" not in payload
    assert "sensitive output" not in payload
    assert "Administrator" not in payload
    assert "do-not-store" not in payload
    assert sanitized["facts_count"] == 1
    assert sanitized["steps"]["agent-1"]["steps"][0]["ability_id"] == "ability-1"


def test_cleanup_pending_while_caldera_is_in_cleanup_state() -> None:
    result = verify_cleanup(
        "cleanup", [{"id": "cleanup-1", "cleanup": 1, "status": -3, "finish": None}]
    )
    assert result.status == "pending"
    assert result.pending_link_ids == ["cleanup-1"]


def test_cleanup_passes_only_when_every_cleanup_link_succeeds() -> None:
    result = verify_cleanup(
        "finished",
        [
            {"id": "cleanup-1", "cleanup": 1, "status": 0, "finish": "done"},
            {"id": "normal-1", "cleanup": 0, "status": 1, "finish": "done"},
        ],
    )
    assert result.status == "passed"
    assert result.successful_cleanup_links == 1


def test_cleanup_fails_for_out_of_time() -> None:
    result = verify_cleanup("out_of_time", [])
    assert result.status == "failed"


@pytest.mark.asyncio
async def test_mitre_coverage_counts_success_attempt_and_skip_separately() -> None:
    abilities = {
        "ability-2": {
            "ability_id": "ability-2",
            "technique_id": "T1057",
            "technique_name": "Process Discovery",
            "tactic": "discovery",
        }
    }

    async def lookup(ability_id: str) -> dict:
        return abilities[ability_id]

    coverage = await build_mitre_coverage(
        "cmp_12345678", "demo-tenant", sample_report(), lookup
    )
    assert coverage.summary.planned_techniques == 2
    assert coverage.summary.attempted_techniques == 1
    assert coverage.summary.covered_techniques == 1
    assert coverage.summary.coverage_percent == 50.0
    by_id = {item.technique_id: item for item in coverage.techniques}
    assert by_id["T1087"].status == "covered"
    assert by_id["T1057"].status == "skipped"
