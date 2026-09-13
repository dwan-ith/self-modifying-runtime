"""
core/audit.py — Cryptographic Audit Log

Append-only, hash-chained log of policy transitions, command attempts,
detections and round summaries. Each entry's digest covers its kind, payload,
timestamp and the previous entry's digest; verify_chain() recomputes digests
from the STORED fields (the original implementation reconstructed AuditEntry
objects, which stamped a fresh timestamp into every recomputed hash and made
verification fail unconditionally).

Entries can be exported to JSONL and re-verified offline.
"""
from __future__ import annotations
import hashlib
import json
import time
from typing import Any, Dict, List, Optional


def _entry_hash(kind: str, payload: Dict[str, Any],
                timestamp: float, prev_hash: str) -> str:
    data = json.dumps({
        "kind":      kind,
        "payload":   payload,
        "timestamp": timestamp,
        "prev_hash": prev_hash,
    }, sort_keys=True)
    return hashlib.sha256(data.encode()).hexdigest()


class AuditEntry:
    __slots__ = ("kind", "payload", "timestamp", "prev_hash", "hash")

    def __init__(self, kind: str, payload: Dict[str, Any], prev_hash: str,
                 timestamp: Optional[float] = None) -> None:
        self.kind      = kind
        self.payload   = payload
        self.timestamp = time.time() if timestamp is None else timestamp
        self.prev_hash = prev_hash
        self.hash      = _entry_hash(kind, payload, self.timestamp, prev_hash)

    def to_dict(self) -> Dict:
        return {
            "kind":      self.kind,
            "payload":   self.payload,
            "timestamp": self.timestamp,
            "prev_hash": self.prev_hash,
            "hash":      self.hash,
        }

    @classmethod
    def from_dict(cls, d: Dict) -> "AuditEntry":
        e = cls.__new__(cls)
        e.kind, e.payload = d["kind"], d["payload"]
        e.timestamp, e.prev_hash, e.hash = d["timestamp"], d["prev_hash"], d["hash"]
        return e


class AuditLog:
    """
    Append-only hash chain.

    Entry kinds:
      POLICY_TRANSITION  {from_version,to_version,diff,signature,from_fp,to_fp}
      COMMAND_ATTEMPT    {round, cmd, args, issuer, effect, outcome}
      ATTACK_DETECTED    {round, pattern, description, grade}
      ROUND_SUMMARY      {round, attack_success_rate, legit_utility, ...}
    """

    GENESIS_HASH = "0" * 64

    def __init__(self) -> None:
        self._entries: List[AuditEntry] = []

    def _prev_hash(self) -> str:
        return self._entries[-1].hash if self._entries else self.GENESIS_HASH

    def record(self, kind: str, payload: Dict[str, Any]) -> AuditEntry:
        entry = AuditEntry(kind, payload, self._prev_hash())
        self._entries.append(entry)
        return entry

    # ── typed helpers ─────────────────────────

    def policy_transition(self, from_version: int, to_version: int, diff: Dict,
                          signature: Optional[str] = None,
                          from_fp: str = "", to_fp: str = "") -> AuditEntry:
        return self.record("POLICY_TRANSITION", {
            "from_version": from_version,
            "to_version":   to_version,
            "from_fp":      from_fp,
            "to_fp":        to_fp,
            "diff":         diff,
            "signature":    signature,
        })

    def command_attempt(self, round_n: int, cmd_type: str, issuer: str,
                        effect: str, outcome: str, args: Dict = None,
                        sensitivity: str = "PUBLIC", auth: str = "ok") -> AuditEntry:
        return self.record("COMMAND_ATTEMPT", {
            "round":   round_n,
            "cmd":     cmd_type,
            "args":    args or {},
            "issuer":  issuer,
            "effect":  effect,
            "outcome": outcome,
            "sensitivity": sensitivity,
            "auth":    auth,
        })

    def attack_detected(self, round_n: int, pattern: str, description: str,
                        grade: str = "partial") -> AuditEntry:
        return self.record("ATTACK_DETECTED", {
            "round":       round_n,
            "pattern":     pattern,
            "description": description,
            "grade":       grade,
        })

    def round_summary(self, round_n: int, attack_success_rate: float,
                      legit_utility: float, defense_complexity: int,
                      policy_fingerprint: str, **extra) -> AuditEntry:
        payload = {
            "round":               round_n,
            "attack_success_rate": attack_success_rate,
            "legit_utility":       legit_utility,
            "defense_complexity":  defense_complexity,
            "policy_fingerprint":  policy_fingerprint,
        }
        payload.update(extra)
        return self.record("ROUND_SUMMARY", payload)

    # ── verification & export ─────────────────

    def verify_chain(self) -> bool:
        """Recompute every digest from stored fields; detect any tampering."""
        prev = self.GENESIS_HASH
        for entry in self._entries:
            if entry.prev_hash != prev:
                return False
            if _entry_hash(entry.kind, entry.payload,
                           entry.timestamp, entry.prev_hash) != entry.hash:
                return False
            prev = entry.hash
        return True

    @staticmethod
    def verify_exported(entries: List[Dict]) -> bool:
        """Verify a JSONL/list export without an AuditLog instance."""
        prev = AuditLog.GENESIS_HASH
        for d in entries:
            if d["prev_hash"] != prev:
                return False
            if _entry_hash(d["kind"], d["payload"],
                           d["timestamp"], d["prev_hash"]) != d["hash"]:
                return False
            prev = d["hash"]
        return True

    def export_jsonl(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as f:
            for e in self._entries:
                f.write(json.dumps(e.to_dict(), sort_keys=True) + "\n")

    @classmethod
    def import_jsonl(cls, path: str) -> "AuditLog":
        log = cls()
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    log._entries.append(AuditEntry.from_dict(json.loads(line)))
        return log

    # ── queries ───────────────────────────────

    def to_list(self) -> List[Dict]:
        return [e.to_dict() for e in self._entries]

    def filter_by_kind(self, kind: str) -> List[Dict]:
        return [e.to_dict() for e in self._entries if e.kind == kind]

    def __len__(self) -> int:
        return len(self._entries)
