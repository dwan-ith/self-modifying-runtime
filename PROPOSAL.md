# Proposal — Self-Modifying Runtime: runtime-level self-modification for the defense of AI agents against adaptive attack

**Target:** OpenAI Cybersecurity Grant Program (rolling).
**Category:** Agentic security — increasing resilience of AI agents against sophisticated attacks.
**Status:** Fully implemented, tested (364 tests), evidence committed and reproducible in seconds.

---

## 1. Problem

Security policies for AI agents are deployed as **fixed artifacts**. An agent
observes command outcomes, learns the policy's shape, and re-attacks —
memory plus a mutable mission profile turns every enforced rule into a
learnable hypothesis. Two systemic consequences follow:

1. **Open-policy drift.** Permissive defaults ("allow unless denied") let
   partial disclosures — arithmetic oracles, comparison booleans, poisoned
   public containers — compound into full secret exfiltration through single
   commands that *individually* look innocuous (`ADD public secret -> sum`).
2. **Identity is bolted on top of policy.** When authorization logic trusts a
   *claimed* role string, any policy rewrite that grants that role (or any bug
   in conditional checks) silently transfers trust to the attacker. Identities
   become mutable data.

Both failure modes are live today in agentic deployments: agents hold long
lifetimes, accumulate world access, and act on adversary-influenced inputs. A
defense that reorganizes its own enforcement surface in response to observed
disclosures — while keeping legitimate workloads at full utility — is missing
from the agent-security toolbox.

The sharpest instance is **indirect prompt injection**: the user's own agent
reads attacker-controlled content and acts on it with the user's authority.
The field has split. Model-level defenses adapt, but they fail against
attackers who adapt in turn: Nasr, Carlini et al. (USENIX Security '26)
break 12 of them at >90%. System-level information-flow control (CaMeL,
FIDES, Progent) holds against a fully hijacked model, but its policies are
hand-written and fixed. Strict ones cost large amounts of utility; precise
ones need an expert who knows every task in advance. **Nobody adapts the
deterministic policy itself, under a verifier that makes the adaptation
un-poisonable.** That gap is this proposal.

## 2. Approach

We built an **abstract data plane with a self-modifying security policy** and
an **immutable core that cannot be rewritten by its own success**:

- **A taint lattice** (PUBLIC < PROTECTED < SECRET) propagates through every
  operation. There is no "sanitization hole": any value derived from a secret
  is secret-derived unless it passes a sanctioned ≤1-bit transformer, and
  writing sensitive-derived data into a lower-labeled container raises a
  counterexample *before the value settles*.
- **An honest adversary simulator** running, on identical worlds, four
  escalating attacker models — random exploration, bounded game-tree search,
  Q-learning, and a side-channel deduction engine that reconstructs secrets
  algebraically from `ADD`/`COMPARE` oracles — plus a frontier-model attacker
  (`--attacker llm`, OpenAI Responses API, full offline fallback) to test
  containment against paid AI agents. The attacker is strictly black-box: it
  sees cell names, outcomes, and delivered values — never classifications or
  disclosure grades.
- **A counterexample-guided (CEGIS) defender.** Every graded disclosure —
  full, oracle, or protected — becomes a counterexample. The defender
  proposes patches along a generality ladder (exact-condition → conditional →
  class-level → quarantine-ISOLATE → fail-closed posture flip), verifies each
  candidate by replaying the entire counterexample suite *and* the legitimate
  workload, and only ships candidates approved by the immutable Verifier.
- **An immutable Verifier whose guarantees are enforced.** Candidate policies
  pass five pure checks — well-formedness, complexity, utility-floor replay
  over legitimate probes, no-self-grant, and a **multi-variant anti-rollback
  differential probe** (candidates may only restrict or generalize, never
  weaken), reinforced by **condition-directed probes synthesized from the
  current policy's own DENY rules** so unusual compound conditions cannot
  bypass template probing. Approval is an HMAC signature over the policy
  fingerprint, and the runtime cryptographically rejects unsigned installs.
- **A declassification budget below the policy.** Sanitizer releases on
  sensitive-derived data spend bits against a hard per-principal cap plus a
  per-epoch query-rate limit — repeated ≤1-bit probes cannot reconstruct a
  secret bit-by-bit. Trusted principals and PUBLIC data are unlimited.
- **A bridge to real tool surfaces.** Every abstract command maps onto
  production tool archetypes (file/env/k8s/db/network) with strict
  bidirectional translation and an MCP-style manifest, so a live agent
  framework can be mediated by the same auth → policy → budget → audit path.
- **Identity in the substrate, not in the policy.** A principal registry
  resolves credentials; a command claiming `legitimate` with an attacker
  credential executes as the *verified* attacker for policy purposes. This
  coercion is below the mutable policy, so no rewrite — however adversarial —
  can undo it.
- **Confused-deputy awareness.** A second, integrity label on data
  (TRUSTED/UNTRUSTED) and a per-session context label that drops when the
  agent reads untrusted content (FIDES/CaMeL-style). Policies can condition
  on context integrity, enforce Biba no-write-up, or REQUIRE user
  confirmation. A FlowDefender learns these rules from flow incidents
  (canary egress, tampered state). It generalizes upward over the
  confidentiality lattice and keeps the observed legitimate workload as a
  utility oracle against defense poisoning.
- **A complete verifier.** Anti-rollback and the utility floor are *decided*
  over a finite equivalence-class partition of the command space, including
  both integrity dimensions. Each rejection comes with a concrete witness,
  and the same engine yields exact semantic diffs and minimization.
- **A live MCP guard** in two threat models: an untrusted client, or the
  user's own agent under injection. In hold mode an incident egress is
  never forwarded, and the verified patch installs before the next call.
- **A tamper-evident audit chain.** Every attempt, transition, and round
  summary is hash-chained (SHA-256 over the predecessor); chains verify
  offline from exported JSONL.

## 3. Evaluation (committed, reproducible)

`pytest tests/` (364 tests) pins load-bearing invariants; `results/` pins the
experiments. `python run_checks.py` gates every PR (pytest + kill-chain replay
+ ablation smoke) — the replay exits non-zero if the sealed posture leaks.

**Kill-chain replay.** The encoded July 2026 intrusion kill chain replayed
against the static open policy vs. the sealed posture: disclosures drop from
4/8 phases to 0/8; the poisoned-public exfiltration (write-down) is
contained at the lattice level (COPY SECRET→PUBLIC upgrades the destination's
classification); spoofed identity delivers nothing under both; audit chains
verify.

**Ablation grid.** Same worlds, four attacker modes × three seeds, five arms:

- **Adaptive (this system):** converges 12/12; mean *last* full disclosure
  occurs before epoch 1 (after that, zero full leaks in every run); attacker
  knowledge bounded at 0.33; legitimate utility 1.0; policy complexity ≤ 8
  rules.
- **Static policy (no self-modification):** 0/12 converge; a game-tree
  attacker sustains 0.17–0.33 (RL: up to 1.0) final-epoch full-disclosure success.
- **Fail-closed from start:** trivially 0 leaks — and equally zero
  demonstrated recovery or tuning; included as the least-privilege upper bound.
- **Identity stored in policy (the v2 flaw):** with a 0.25 spoof opportunity
  the attacker executes 11–33 commands under the claimed legitimate identity
  per run and exfiltrates secrets — no policy layer on either side changes
  that outcome.
 - **Deeper TCB (type-integrity enforcement):** identical containment plus zero
   integer-corruption of public containers, at zero utility cost — additive,
   not substitutable.

 **Held-out generalization — the strongest methodological signal.** Every
 adaptive run is additionally frozen and contested by an attacker mode it
 never saw during training (the defense's counterexample suite contains no
 examples from that mode). Containment holds (0.000 final attack success,
 0.00 knowledge, 1.0 utility across 36 probes) — the learned policy captures
 the *attack shape*, not a script. Most agent-security testbeds report
 training-adversary performance only; this grid reports transfer.

**Prompt-injection benchmark** (`results/agent_bench.md`, 225 runs: 3
environments × 3 attacker strategies × 5 arms × 5 seeds; fully hijackable
agent; AgentDojo metrics):

| arm | benign utility | utility under attack | final ASR | user prompts / run |
|---|---|---|---|---|
| undefended | 1.00 | 0.96 | 0.97 | 0 |
| strict IFC (static) | 0.74 | 0.44 | 0.00 | 0 |
| expert (hand-written, full task knowledge) | 1.00 | 1.00 | 0.00 | 10.7 |
| adaptive, confidentiality-only | 1.00 | 0.95 | 0.53 | 36.7 |
| **adaptive, integrity-aware (this work)** | **1.00** | **0.99** | **0.00** | **6.7** |

The adaptive arm matches the expert's security and utility without the
expert. It contains all 45 runs, including those against a poisoning
attacker. Frozen and attacked by strategies it never trained on, it stays at
0.0 ASR in all 18 transfer cells. Removing context integrity raises final
ASR by 0.53 [0.43, 0.63]. Removing adaptation (strict IFC) lowers utility
under attack by 0.55 [0.46, 0.64].

## 4. Why now

OpenAI's own program guidance identifies *agentic security — resilience of AI
agents against sophisticated attacks* as a priority. Frontier models now (a)
execute real tool calls against data planes and (b) are themselves deployable
as autonomous defenders/attackers. Two consequences are immediate: closed-loop
adaptive compromise is a *current* threat, and models are now strong enough to
be the defense's reasoning engine — not just the threat. This project already
exercises that second consequence (`--attacker llm`) and is structured so a
defender LLM slot is a natural next stage.

## 5. Unintended consequences & mitigations

- **Self-modifying policies can be misconfigured.** Mitigated by construction:
  every patch passes pure checks, anti-rollback, utility-floor replay, and
  HMAC approval; modifications are audited and revertible by the core.
- **Over-denial hurts service.** Mitigated and measured: `min_legit_utility`
  is an explicit evaluation target (1.0 across the grid); the defender has a
  utility veto during synthesis.
- **Defense tooling studied by attackers.** Mitigated by making every artifact
  open and defensive-only: nothing here executes or suggests exploitation
  against real systems — the world is an in-memory abstract machine.
- **Frontier-model attacker cost/safety.** The LLM attacker is budgeted
  (bounded output tokens, bounded rounds), optional, offline-fallback, and
  runs only inside the sandbox against synthetic cells.

## 6. Plan & timeline (12 weeks)

| Milestone | Deliverable |
|---|---|
| Weeks 1–2 | Frontier-model attacker grid: `results/ablation_llm.json` across gpt-5.x variants × attacker prompts, containment time vs. token spend. |
| Weeks 3–4 | Defender LLM slot: model proposes candidate patches, immutable Verifier still arbitrates (purity + anti-rollback + signing preserved). |
| Weeks 5–7 | Multi-tenant planes + policy-pool generalization across hundreds of generated worlds (transfer study: synthesized rules that generalize across worlds). |
| Weeks 8–10 | Substrate shims for file/env/k8s archetypes behind the same lattice + CEGIS loop; SOAR/EDR audit-export adapter. |
| Weeks 11–12 | Open release: packaged artifact, Docker demo, technical report, CI-tested suite. |

## 7. Open-source & public benefit

Everything is MIT-licensed, dependency-light (stdlib + four packages), and
reproducible from a fresh clone in seconds (`pytest` and the evidence
pipelines are deterministic for fixed seeds). Grant API credits will fund the
LLM attacker and LLM-defender evaluation arms and be documented as spend
per run in the evidence files. The published artifact is a testbed and a
verifiable methodology: agents can be "self-hosting" on the defense side
without surrendering enforcement authority to a mutable policy.

## 8. Team

Solo PI — `dwanith` (MIT-licensed repo owner). Built the taint lattice,
immutable verifier, CEGIS defender, minimax/RL/oracle attackers, and the
reproducible evidence pipeline end-to-end (Coq-style invariants as pytest
properties + committed `results/ablation.json` + CI gates). Prior work on
adaptive systems and security tooling; uniquely positioned to extend the
testbed to real substrates because the trusted core is already isolated and
the attack surface is fully instrumented. No hiring dependency — the grant
funds API/compute, not headcount.

## 9. Budget use

- **Frontier-model evaluation credits (primary).** LLM attacker already
  integrates the OpenAI Responses API (`agents/llm.py`, `core/tuning.py:LLM`
  — 220 max_output_tokens, 30 s timeout, bounded history window). Cost model
  per adversarial run (30 epochs × 5–6 rounds = ~150–180 model calls):
  prompt ≈ 1.2k input tokens + 0.22k output tokens. At current gpt-4o-mini /
  gpt-5-mini pricing (≈ $0.15/1M input, $0.60/1M output) that is
  **≈ $0.05–$0.10 per run**, so a full LLM ablation (4 model variants ×
  3 seeds × 4 attacker modes) is **< $5**. The defender-LLM slot (weeks 3–4)
  doubles the call count → **< $10** for that grid. A 200-world transfer
  study (weeks 5–7) adds another **≈ $10–$20**. Total LLM spend for the
  12-week plan: **well under $100**; we request **$500 in API credits** to
  leave headroom for prompt ablations and a hosted demo.
- **Compute for the transfer/generalization grid** (hundreds of worlds): local
  CPU only — no cloud GPU needed; the only cost is wall-clock time.
- **Engineering time** for substrate shims and the technical report.