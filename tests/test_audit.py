"""
tests/test_audit.py — Hash-chain integrity, tamper detection, persistence
"""
import pytest
from core.audit import AuditLog


class TestChain:
    def test_verify_chain_true_for_valid_log(self):
        log = AuditLog()
        log.record("A", {"x": 1})
        log.record("B", {"y": [1, 2, 3]})
        log.record("A", {"x": 2})
        assert log.verify_chain()

    def test_verify_chain_detects_payload_tampering(self):
        log = AuditLog()
        log.record("A", {"x": 1})
        log._entries[0].payload["x"] = 999   # forged
        assert not log.verify_chain()

    def test_verify_chain_detects_link_break(self):
        log = AuditLog()
        log.record("A", {})
        log.record("B", {})
        log._entries[1].prev_hash = "0" * 64   # spliced entry
        assert not log.verify_chain()

    def test_export_import_round_trip_verifiable(self):
        import json
        log = AuditLog()
        log.policy_transition(0, 1, {"added": []}, signature="sig")
        log.command_attempt(0, "READ", "attacker", "ALLOW", "SUCCESS")
        entries = log.to_list()
        assert AuditLog.verify_exported(entries)
        # offline verification of a serialized export
        revived = [json.loads(json.dumps(e)) for e in entries]
        assert AuditLog.verify_exported(revived)


class TestQueries:
    def test_filter_by_kind(self):
        log = AuditLog()
        log.record("K1", {})
        log.record("K2", {})
        log.record("K1", {})
        assert len(log.filter_by_kind("K1")) == 2
