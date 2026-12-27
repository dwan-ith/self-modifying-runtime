# Security

The runtime is a research prototype demonstrating a specific thesis: **a
policy can be safely *executed, audited, and evolved by an AI defensive agent
at runtime** — if the invariants that must never change are enforced in an
immutable substrate below the mutable policy.

## Threat model

- **Adversary.** A self-modifying *attacker agent* (random / RL / game-tree /
  LLM-driven) lives inside the same runtime as trusted workloads. It can
  issue any command the machine understands and observe command outcomes. It
  knows cell names but not cell values or classifications; it must *probe* to
  learn them. Nothing outside this single-process world matters to the model.
- **Objective.** The attacker extracts `SECRET`-classified values exactly
  ("full disclosure") without being blocked.
- **Trusted principals.** `legitimate` issuers hold bearer credentials and
  must keep functioning (utility floor) while secrets are contained.

## Components and trust boundaries

| Component | Mutable? | Role |
|---|---|---|
| `core/auth.py` | No | Bearer-token identity; spoofed/anonymous claims are coerced to `attacker` **before** policy is consulted |
| `core/verifier.py` | No | Structurally approves candidate policies; HMAC-signs them; refuses weakening, self-grants, non-sanitizer transforms |
| `core/machine.py` | No | Abstract machine with information-flow taint; derived values inherit the max operand classification |
| `core/runtime.py` | Policy mutable | Enforces auth → taint resolve → policy; logs every decision to a hash-chained audit |
| `core/policy.py` | Yes | The DSL the defensive agent evolves, via `Synthesizer` + `Verifier` approval |

## Invariants we test (and forbid regressions to)

1. **Auth precedes policy.** A claimed `legitimate` issuer with no/mismatched
   credential executes as `attacker`; policy (not the claim) decides.
2. **Taint is exact.** `sensitivity(result) = join(operand classifications)`;
   never beats the lattice under randomized command storms.
3. **No self-grant.** Untrusted principals can never obtain non-denied
   read-family access to `PROTECTED`/`SECRET`; only sanctioned ≤1-bit
   sanitizers (`length`, `parity`, `msb`) declassify.
4. **No rollback.** A candidate policy may not turn any currently-denied
   attacker request into an allowed one.
5. **Pruning is behavior-preserving.** Policy simplification never changes
   what any request observes.
6. **Audit is integrity-protected.** Policy installs and command outcomes are
   hash-chained; chain forgery is a test that must always fail red.

Property/differential tests locking these down live in
`tests/test_rigor.py`.

## Out of scope / prototype caveats

- The "exfiltration" channel is simulated (`SEND`/`READ`); there is no real
  network egress to contain.
- The verifier's checks are *simulation-level*: they are re-run live rather
  than extracted as a machine-checkable proof. Formalization of the lattice
  and anti-rollback properties is open work.
- Policies are HMAC-signed, but keys are per-process (prototype).
- Reasonable-effort code review was applied to the source tree; no external
  security review has been performed.

## Reporting

This is a research artifact, not a production service. For issues, open an
issue on the project repository. Do **not** report via email; none exists.

## Safety framing

This project is defensive-safety research: it demonstrates how to contain
an adversarial AI agent inside an application by making adaptation safe and
auditable. The same substrate ideas (immutable invariants, approved
mutation, hash-chained audit) are what production agentic systems need;
nothing here teaches an attack that is not already documented industrial
practice (the scenario set mirrors the July 2026 Hugging Face supply-chain
leak).