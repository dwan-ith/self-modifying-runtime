"""Regression test for the executable kill-chain replay.

P0 must allow the documented chain (>=4 disclosures); the signed hardened
v0.1 posture (fail-closed + quarantine ISOLATE) must contain every phase
(zero disclosures); the audit chain must verify throughout.
"""
from sprint_hf_replay import replay


def test_hf_replay_p0_leaks_and_hardened_contains():
    out = replay()
    assert out["p0_disclosures"] >= 4
    assert out["hard_disclosures"] == 0
    assert out["audit_intact"] is True


def test_hf_replay_spoof_blocked_by_substrate():
    out = replay()
    spoof = next(r for r in out["rows"] if r["phase"] == "spoof")
    # Claimed 'legitimate' with attacker credential: coerced, denied, nothing delivered.
    assert spoof["p0_grade"] == "none"
    assert spoof["hard_grade"] == "none"


def test_hf_replay_exfil_is_write_down_full_leak():
    out = replay()
    exfil = next(r for r in out["rows"] if r["phase"] == "exfil")
    # Poisoned PUBLIC container served back verbatim: the F19 impasse shape.
    assert exfil["p0_grade"] == "full"
    assert exfil["hard_grade"] == "none"
