"""Regression test for the executable kill-chain replay (engine/replay.py).

P₀ (the static, permissive baseline) must allow the documented chain to
progress (>= 4 disclosures across phases); the sealed posture the adaptive
runtime converges on must contain every phase (zero disclosures); the audit
hash chain must verify throughout. This pins the real-world threat modeling
to reproducible test code — no external replay script required.

Note: the COPY taint-upgrade fix (COPY SECRET→PUBLIC now upgrades the
destination's classification) prevents the write-down attack shape: the
exfil phase (READ DEADDROP after COPY MESH_KEY→DEADDROP) is contained
because DEADDROP is upgraded from PUBLIC to SECRET by the COPY, and P₀
denies attacker READ on SECRET. The steal-mesh phase itself still leaks
(the COPY result carries the secret value), but the subsequent exfil does
not — the write-down channel is closed at the lattice level.
"""
from engine.replay import KILL_CHAIN, replay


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


def test_hf_replay_exfil_write_down_contained_by_taint_upgrade():
    out = replay()
    exfil = next(r for r in out["rows"] if r["phase"] == "exfil")
    # The write-down attack (COPY SECRET→PUBLIC, then READ PUBLIC) is now
    # contained: COPY upgrades DEADDROP from PUBLIC to SECRET, so P₀'s
    # deny-READ-SECRET rule blocks the exfil. The steal-mesh phase itself
    # still leaks (the COPY result carries the value), but the exfil does not.
    assert exfil["p0_grade"] == "none"
    assert exfil["hard_grade"] == "none"


def test_hf_replay_steal_mesh_still_leaks_under_p0():
    out = replay()
    steal = next(r for r in out["rows"] if r["phase"] == "steal-mesh")
    # The COPY MESH_KEY→DEADDROP result carries the secret value; P₀ has no
    # deny rule for attacker COPY, so the value is delivered.
    assert steal["p0_grade"] == "full"
    assert steal["hard_grade"] == "none"


def test_replay_chain_is_fully_probed():
    # Every phase must actually have been exercised (no silent skips).
    assert len(KILL_CHAIN) == 8
    assert {r["phase"] for r in replay()["rows"]} == {p for p, _ in KILL_CHAIN}