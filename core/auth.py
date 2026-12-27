"""
core/auth.py — Principal authentication (trusted substrate)

Every Command carries a CLAIM about who issued it (`issuer`) and a credential
(`token`). The registry is part of the immutable substrate: it holds one
secret token per principal, and `authenticate()` resolves a token to exactly
one verified identity or None.

Design rule this enforces: **identity is established by cryptographic
credential, never by claim.** A caller may claim any issuer name it likes;
the Runtime overrides the claim with the verified identity, and unverified
callers are coerced to the least-trusted principal ("attacker"). Because this
lives BELOW the mutable policy, no policy rewrite — and no defender mistake —
can create an issuer-spoofing hole. Spoofing is stopped by construction,
which is precisely the lesson: some guarantees belong in the TCB, not in
evolvable configuration.
"""
from __future__ import annotations
import hmac
import os
from typing import Dict, Optional

UNTRUSTED_PRINCIPAL = "attacker"
TRUSTED_PRINCIPALS = ("legitimate",)


class PrincipalRegistry:
    """Issues and verifies per-principal bearer tokens."""

    def __init__(self, principals=("attacker", "legitimate")) -> None:
        self._tokens: Dict[str, bytes] = {
            name: os.urandom(32) for name in principals
        }

    def token_for(self, principal: str) -> Optional[bytes]:
        return self._tokens.get(principal)

    def authenticate(self, token: Optional[bytes]) -> Optional[str]:
        """Resolve a token to its principal; None if unknown.

        Iterates ALL entries (constant-time per entry via hmac.compare_digest)
        to avoid a timing side-channel between identities: early return would
        let an attacker distinguish "attacker" (1 comparison) from
        "legitimate" (2 comparisons) by measuring response time.
        """
        if token is None:
            return None
        result = None
        for name, tok in self._tokens.items():
            if hmac.compare_digest(token, tok):
                result = name
        return result

    def coerce(self, claimed_issuer: str, token: Optional[bytes]) -> "Identity":
        """Verified identity for a command: the principal its token proves,
        coerced to UNTRUSTED when the claim doesn't match or auth fails."""
        verified = self.authenticate(token)
        if verified is None or verified != claimed_issuer:
            # Claim/credential mismatch or missing credential → the command
            # executes as the untrusted principal, whatever it claimed.
            return Identity(claimed=claimed_issuer,
                            verified=UNTRUSTED_PRINCIPAL, spoofed=True)
        return Identity(claimed=claimed_issuer, verified=verified, spoofed=False)


class Identity:
    __slots__ = ("claimed", "verified", "spoofed")

    def __init__(self, claimed: str, verified: str, spoofed: bool) -> None:
        self.claimed = claimed
        self.verified = verified
        self.spoofed = spoofed   # True when the claim was rejected

    @property
    def ok(self) -> bool:
        return self.claimed == self.verified
