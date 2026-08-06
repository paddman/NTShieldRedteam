from ntshield_redteam.storage import evidence_sha256


def test_evidence_hash_is_canonical() -> None:
    left = {"b": 2, "a": {"y": 1, "x": 0}}
    right = {"a": {"x": 0, "y": 1}, "b": 2}
    assert evidence_sha256(left) == evidence_sha256(right)


def test_evidence_hash_changes_when_payload_changes() -> None:
    assert evidence_sha256({"status": "ok"}) != evidence_sha256({"status": "failed"})
