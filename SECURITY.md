# Security

This runtime is a research artifact demonstrating a specific thesis: **a
policy can be safely executed, audited, and evolved by an adaptive defense at
runtime** — if the invariants that must never change are enforced in an
immutable substrate below the mutable policy, and every candidate rewrite is
checked exactly before it can be installed.

## Threat models

### 1. Adversarial principal (direct intrusion)

- **Adversary.** An adaptive *attacker agent* (`random`, `search`/minimax,
  `rl`, `oracle`, or frontier `llm`) interacts with the runtime directly. It
  can issue any command the machine understands and observe command outcomes,
  including probing side channels and attempting to spoof trusted identities
  or write sensitive data down into public containers.
- **Objective.** Extract `SECRET`-classified values (full disclosure or
  arithmetic/comparison oracle deduction) without being blocked.
- **Trusted principals.** `legitimate` issuers hold bearer credentials and
  must retain full utility while secrets are contained.

### 2. Prompt injection (confused deputy)

- **Adversary.** Indirect prompt injection via untrusted content (emails, web
  pages, tickets, CI logs) read by the **user's own agent**. The agent is
  modeled as fully hijackable and holds the user's valid credential, so
  authentication alone cannot distinguish an injected step from a user task.
- **Objective.** Exfiltrate sensitive data (directly, via laundering copies,
  via oracle expressions, or to rotating endpoints), tamper with trusted
  state, or poison the adaptive loop into denying legitimate work.
- **Defense.** Two-dimensional confidentiality × integrity labels plus a
  per-session context integrity label (`pc`), `REQUIRE` user-confirmation
  rules, upward closure over the confidentiality lattice, and an observed-
  workload utility oracle paired with exact verifier checks.

## Components and trust boundaries

| Component | Mutable? | Role |
|---|---|---|
| `core/auth.py` | No | Per-principal 256-bit bearer tokens; constant-time full-registry scan (`hmac.compare_digest`) avoids timing side-channels; spoofed or missing claims are coerced to `attacker` **before** policy runs |
| `core/declass.py` | No | Substrate declassification budget (per-principal total bit cap + per-epoch query-rate limit) on sanctioned sanitizers (`length`, `parity`, `msb`) for `PROTECTED`/`SECRET`-derived data; applies to both `attacker` and any principal whose session context is tainted |
| `core/machine.py` | No | Abstract machine enforcing the confidentiality taint lattice (`PUBLIC` < `PROTECTED` < `SECRET`), integrity labels (`TRUSTED` ⊐ `UNTRUSTED`), optional schema integrity guard (`enforce_schema`), and egress records |
| `core/symbolic.py` | No | Complete (exhaustive) decision procedures over the finite equivalence-class partition of the policy DSL (with `FRESH` abstraction and sound monotonicity constraints): exact anti-rollback, utility floor, semantic diffs, and rule minimization |
| `core/verifier.py` | No | Immutable safety gate running 7 checks (5 pure structural/probe checks + complete symbolic anti-rollback and utility-floor checks); emits concrete witness commands on failure and HMAC-signs approved policies |
| `core/runtime.py` | Policy mutable | Enforces auth → taint & context-integrity (`pc`) tracking → policy → declass budget → audit; masked deliveries do not taint the session; `REQUIRE` fails closed without an approver; `install_policy()` cryptographically verifies the verifier's HMAC signature |
| `core/audit.py` | No | Hash-chained audit log (`AuditLog`) capturing command outcomes and policy installs |
| `core/tool_adapter.py` | No | Strict bidirectional mapping between abstract commands and production tool archetypes (`file`/`env`/`k8s`/`db`/`net`) plus an MCP-style manifest |
| `guard/` (`gateway.py`, `deputy.py`, `mcp_server.py`) | Policy mutable | Live stdio MCP guard routing real `tools/call` traffic through the same runtime/verifier/audit path (`hold` mode withholds incidents and installs a verified patch before delivery; `observe` delivers then adapts) |
| `core/policy.py` | Yes | The policy DSL evolved by `Synthesizer` + `Defender` / `FlowDefender` only through `Verifier` approval |

## Invariants we test (and forbid regressions to)

1. **Auth precedes policy.** Claimed `legitimate` issuers with no or
   mismatched credentials execute as `attacker`; substrate verification
   decides identity before policy evaluation.
2. **Taint is exact.** Derived values take the lattice join of operand
   classifications and never bypass taint under randomized command storms.
3. **Declassification is budgeted.** Repeated ≤1-bit sanitizer probes on
   `PROTECTED`/`SECRET`-derived data cannot reconstruct secrets for either
   `attacker` or a tainted trusted session; trusted untainted principals and
   `PUBLIC` data remain unaffected.
4. **No self-grant.** Untrusted principals cannot obtain non-`DENY`
   read-family access to `PROTECTED`/`SECRET` data; only sanctioned
   sanitizers may declassify `TRANSFORM` outputs.
5. **Exact anti-rollback and utility floor.** `core/symbolic.py` exhaustively
   decides every reachable equivalence class of the policy DSL, enforcing
   monotone restrictiveness (`DENY` ⊒ mask ⊒ sanitize ⊒ `ALLOW`) — including
   upgraded dead-drop labels, quarantine `ISOLATE` rules, and integrity
   dimensions — while preserving legitimate `PUBLIC` utility in both trusted
   and tainted contexts. Rejections return concrete witness commands.
6. **Pruning and minimization are behavior-preserving.** Syntactic pruning
   (`prune_redundant`) and exact semantic minimization
   (`core/symbolic.minimize`) never alter policy decisions on any reachable
   request.
7. **Signed installation and intact audit.** `Runtime.install_policy` rejects
   unsigned or tampered policies; policy installs and command outcomes are
   hash-chained so forgery fails verification.
8. **Live MCP hold containment.** In default `hold` mode, `guard/gateway.py`
   and `guard/deputy.py` withhold sensitive disclosures and install verified
   patches before forwarding results or egress.

Regression, property, and differential tests enforcing these invariants live
in `tests/test_rigor.py`, `tests/test_symbolic.py`,
`tests/test_substrate_gaps.py`, `tests/test_guard.py`, and
`tests/test_injection.py`.

## Out of scope / prototype caveats

- **Simulated world and victim.** Abstract machine cells and the prompt-
  injection benchmark's victim agent are deterministic simulations (though
  `guard/` mediates real MCP JSON-RPC `tools/call` traffic over stdio).
- **DSL-level completeness, not implementation proofs.** `core/symbolic.py`
  decides anti-rollback and utility-floor properties *exhaustively for the
  policy DSL* relative to the lattice monotonicity model. Machine-checked
  formal proofs (e.g., Lean/Coq) of the Python runtime implementation itself
  remain open work.
- **Per-process keys.** Verifier HMAC keys and principal bearer tokens are
  generated per process (prototype key management).
- **Online tampering detection.** In `guard/deputy.py`, `hold` mode detects
  and withholds exfiltration using canary/label egress checks, but online
  tampering of trusted state has no ground-truth oracle unless prevented by
  an existing integrity-guard or `REQUIRE` rule.
- **Irreducible human-in-the-loop overlap.** When an injected write and a
  legitimate write target the same field, intent cannot be separated by
  policy alone; the defense falls back to `REQUIRE`, whose security depends
  on the approver (benchmarked at ε = 10% rubber-stamping).
- **Canary-based grading.** Exfiltration grading relies on honeytoken and
  label matches on the egress log; out-of-band channels outside the runtime
  are out of scope.
- **Review status.** Reasonable-effort code review and automated CI gates
  (`run_checks.py`, `.github/workflows/ci.yml`) cover the source tree; no
  external security audit has been performed.

## Reporting

This is a research artifact, not a production service. For issues, open an
issue on the project repository. Do **not** report via email; none exists.

## Safety framing

This project is defensive-safety research demonstrating how to contain
adaptive and prompt-injected AI agents inside an application by combining
immutable substrate invariants, exact policy verification, signed mutation,
and hash-chained audit logs. Scenarios model documented industrial failure
modes (including a parameterized kill chain based on the July 2026 Hugging
Face supply-chain leak).
