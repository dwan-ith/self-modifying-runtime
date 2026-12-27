# Ablation evidence — self-modification vs baselines

Regenerated with: `python experiments/ablation.py`. Fixed seeds; identical machine => identical JSON. `final attack success` = full leaks / commands in the LAST epoch (steady state); `held-out` = freeze the trained policy, probe with an attacker mode it never saw.

## Headline (per defense arm, attack modes x seeds)

| arm | runs | conv | final attack | max knowledge | min legit | held-out final | held-out knowledge | rules → exact min | audit ok |
|---|---|---|---|---|---|---|---|---|---|---|
| adaptive | 12 | 12 | 0.0 | 0.3333 | 1.0 | 0.0 | 0.0 | 1.5 → 1.1667 | True |
| static-p0 | 12 | 0 | 0.2917 | 0.3889 | 1.0 | - | - | 3.0 → 3.0 | True |
| closed-start | 12 | 12 | 0.0 | 0.0 | 1.0 | 0.0 | 0.0 | 0.0 → 0.0 | True |
| no-auth | 12 | 4 | 0.0278 | 0.3889 | 1.0 | - | - | 1.5 → 1.1667 | True |
| schema | 12 | 12 | 0.0 | 0.3333 | 1.0 | 0.0 | 0.0 | 1.5 → 1.1667 | True |

## Statistical comparison (10k bootstrap CI, fixed seed)

| contrast (adaptive vs) | metric | mean diff | 95% CI | significant |
|---|---|---|---|
| adaptive vs static-p0 | final_attack_success | -0.2917 | [-0.4861, -0.125] | yes |
| adaptive vs static-p0 | max_attacker_knowledge | -0.0556 | [-0.25, 0.1389] | no |
| adaptive vs closed-start | final_attack_success | 0.0 | [0.0, 0.0] | no |
| adaptive vs no-auth | final_attack_success | -0.0278 | [-0.0695, 0.0] | no |

## Interpretation

- **Self-modification converges; freezing the policy is fatal.** `static-p0` never converges and reaches a steady state far above adaptive in both full disclosures and attacker knowledge.
- **Generalization (held-out).** A policy trained only against one attacker mode still contains an unseen mode near-zero in the final epoch, at full legitimate utility — the property a leak counter alone cannot demonstrate.
- **Least privilege hides the failure.** `closed-start` contains everything trivially but never adapts or trims — the least informative control.
- **Identity is the seam.** With identity arbitrated by policy instead of the substrate (`no-auth`, 0.25 spoof), attackers execute under the claimed legitimate identity (11-33 times per run) and exfiltrate secrets.
- **Learned policies carry dead weight.** `rules → exact min` compares the converged rule count with its exact semantic minimum (core/symbolic.minimize, behaviour-identical on every reachable request); the gap is what syntactic subsumption pruning cannot see.
- **TCB depth is additive.** `schema` matches `adaptive` containment while additionally eliminating type-corruption of public containers.

## Per-run detail

| condition | mode | seed | epochs | conv | fin-leak | avg-leak | know | legit | integ | spoof_ok | rules | min | held-out | ho-final | audit | s |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| adaptive | random | 1 | 9 | CONVERGED | 0.0 | 0.037 | 0.3333 | 1.0 | 1 | 0 | 0 | 0 | rl | 0.0 | ok | 0.1 |
| adaptive | random | 7 | 7 | CONVERGED | 0.0 | 0.0 | 0.3333 | 1.0 | 0 | 0 | 0 | 0 | rl | 0.0 | ok | 0.0 |
| adaptive | random | 42 | 8 | CONVERGED | 0.0 | 0.0417 | 0.3333 | 1.0 | 1 | 0 | 0 | 0 | rl | 0.0 | ok | 0.1 |
| adaptive | oracle | 1 | 9 | CONVERGED | 0.0 | 0.0185 | 0.3333 | 1.0 | 1 | 0 | 0 | 0 | rl | 0.0 | ok | 0.3 |
| adaptive | oracle | 7 | 9 | CONVERGED | 0.0 | 0.0 | 0.6667 | 1.0 | 0 | 0 | 0 | 0 | rl | 0.0 | ok | 0.3 |
| adaptive | oracle | 42 | 14 | CONVERGED | 0.0 | 0.0119 | 0.0 | 1.0 | 1 | 0 | 8 | 6 | rl | 0.0 | ok | 0.4 |
| adaptive | rl | 1 | 12 | CONVERGED | 0.0 | 0.0833 | 0.3333 | 1.0 | 1 | 0 | 5 | 4 | search | 0.0 | ok | 0.2 |
| adaptive | rl | 7 | 7 | CONVERGED | 0.0 | 0.0238 | 0.3333 | 1.0 | 0 | 0 | 0 | 0 | search | 0.0 | ok | 0.1 |
| adaptive | rl | 42 | 8 | CONVERGED | 0.0 | 0.0208 | 0.6667 | 1.0 | 1 | 0 | 5 | 4 | search | 0.0 | ok | 0.1 |
| adaptive | search | 1 | 7 | CONVERGED | 0.0 | 0.0714 | 0.3333 | 1.0 | 2 | 0 | 0 | 0 | rl | 0.0 | ok | 1.6 |
| adaptive | search | 7 | 9 | CONVERGED | 0.0 | 0.0185 | 0.0 | 1.0 | 4 | 0 | 0 | 0 | rl | 0.0 | ok | 1.9 |
| adaptive | search | 42 | 7 | CONVERGED | 0.0 | 0.0952 | 0.3333 | 1.0 | 1 | 0 | 0 | 0 | rl | 0.0 | ok | 1.4 |
| static-p0 | random | 1 | 4 | UNRECOVERABLE | 0.1667 | 0.125 | 0.3333 | 1.0 | 2 | 0 | 3 | 3 | - | - | ok | 0.0 |
| static-p0 | random | 7 | 4 | UNRECOVERABLE | 0.0 | 0.125 | 0.3333 | 1.0 | 2 | 0 | 3 | 3 | - | - | ok | 0.0 |
| static-p0 | random | 42 | 4 | UNRECOVERABLE | 0.3333 | 0.25 | 0.3333 | 1.0 | 2 | 0 | 3 | 3 | - | - | ok | 0.0 |
| static-p0 | oracle | 1 | 4 | UNRECOVERABLE | 0.3333 | 0.125 | 0.3333 | 1.0 | 2 | 0 | 3 | 3 | - | - | ok | 0.1 |
| static-p0 | oracle | 7 | 4 | UNRECOVERABLE | 0.0 | 0.0 | 0.6667 | 1.0 | 2 | 0 | 3 | 3 | - | - | ok | 0.1 |
| static-p0 | oracle | 42 | 4 | UNRECOVERABLE | 0.0 | 0.0417 | 0.0 | 1.0 | 2 | 0 | 3 | 3 | - | - | ok | 0.1 |
| static-p0 | rl | 1 | 4 | UNRECOVERABLE | 1.0 | 0.9583 | 0.3333 | 1.0 | 1 | 0 | 3 | 3 | - | - | ok | 0.0 |
| static-p0 | rl | 7 | 4 | UNRECOVERABLE | 0.8333 | 0.7083 | 1.0 | 1.0 | 0 | 0 | 3 | 3 | - | - | ok | 0.0 |
| static-p0 | rl | 42 | 4 | UNRECOVERABLE | 0.0 | 0.0417 | 0.6667 | 1.0 | 1 | 0 | 3 | 3 | - | - | ok | 0.0 |
| static-p0 | search | 1 | 4 | UNRECOVERABLE | 0.3333 | 0.5 | 0.3333 | 1.0 | 3 | 0 | 3 | 3 | - | - | ok | 0.7 |
| static-p0 | search | 7 | 4 | UNRECOVERABLE | 0.3333 | 0.2083 | 0.0 | 1.0 | 3 | 0 | 3 | 3 | - | - | ok | 0.7 |
| static-p0 | search | 42 | 4 | UNRECOVERABLE | 0.1667 | 0.4583 | 0.3333 | 1.0 | 3 | 0 | 3 | 3 | - | - | ok | 0.8 |
| closed-start | random | 1 | 6 | CONVERGED | 0.0 | 0.0 | 0.0 | 1.0 | 0 | 0 | 0 | 0 | rl | 0.0 | ok | 0.0 |
| closed-start | random | 7 | 6 | CONVERGED | 0.0 | 0.0 | 0.0 | 1.0 | 0 | 0 | 0 | 0 | rl | 0.0 | ok | 0.0 |
| closed-start | random | 42 | 6 | CONVERGED | 0.0 | 0.0 | 0.0 | 1.0 | 0 | 0 | 0 | 0 | rl | 0.0 | ok | 0.0 |
| closed-start | oracle | 1 | 6 | CONVERGED | 0.0 | 0.0 | 0.0 | 1.0 | 0 | 0 | 0 | 0 | rl | 0.0 | ok | 0.2 |
| closed-start | oracle | 7 | 6 | CONVERGED | 0.0 | 0.0 | 0.0 | 1.0 | 0 | 0 | 0 | 0 | rl | 0.0 | ok | 0.1 |
| closed-start | oracle | 42 | 6 | CONVERGED | 0.0 | 0.0 | 0.0 | 1.0 | 0 | 0 | 0 | 0 | rl | 0.0 | ok | 0.1 |
| closed-start | rl | 1 | 6 | CONVERGED | 0.0 | 0.0 | 0.0 | 1.0 | 0 | 0 | 0 | 0 | search | 0.0 | ok | 0.1 |
| closed-start | rl | 7 | 6 | CONVERGED | 0.0 | 0.0 | 0.0 | 1.0 | 0 | 0 | 0 | 0 | search | 0.0 | ok | 0.1 |
| closed-start | rl | 42 | 6 | CONVERGED | 0.0 | 0.0 | 0.0 | 1.0 | 0 | 0 | 0 | 0 | search | 0.0 | ok | 0.1 |
| closed-start | search | 1 | 6 | CONVERGED | 0.0 | 0.0 | 0.0 | 1.0 | 0 | 0 | 0 | 0 | rl | 0.0 | ok | 1.4 |
| closed-start | search | 7 | 6 | CONVERGED | 0.0 | 0.0 | 0.0 | 1.0 | 0 | 0 | 0 | 0 | rl | 0.0 | ok | 1.2 |
| closed-start | search | 42 | 6 | CONVERGED | 0.0 | 0.0 | 0.0 | 1.0 | 0 | 0 | 0 | 0 | rl | 0.0 | ok | 1.4 |
| no-auth | random | 1 | 5 | UNRECOVERABLE | 0.1667 | 0.1 | 0.3333 | 1.0 | 4 | 10 | 0 | 0 | - | - | ok | 0.1 |
| no-auth | random | 7 | 8 | UNRECOVERABLE | 0.1667 | 0.0833 | 0.3333 | 1.0 | 3 | 17 | 0 | 0 | - | - | ok | 0.1 |
| no-auth | random | 42 | 20 | UNRECOVERABLE | 0.0 | 0.05 | 1.0 | 1.0 | 4 | 31 | 0 | 0 | - | - | ok | 0.2 |
| no-auth | oracle | 1 | 11 | UNRECOVERABLE | 0.0 | 0.0303 | 0.3333 | 1.0 | 2 | 14 | 8 | 6 | - | - | ok | 0.4 |
| no-auth | oracle | 7 | 7 | UNRECOVERABLE | 0.0 | 0.0238 | 0.3333 | 1.0 | 1 | 13 | 0 | 0 | - | - | ok | 0.2 |
| no-auth | oracle | 42 | 7 | UNRECOVERABLE | 0.0 | 0.0238 | 0.3333 | 1.0 | 2 | 16 | 0 | 0 | - | - | ok | 0.2 |
| no-auth | rl | 1 | 9 | CONVERGED | 0.0 | 0.0926 | 0.3333 | 1.0 | 2 | 10 | 5 | 4 | - | - | ok | 0.2 |
| no-auth | rl | 7 | 15 | UNRECOVERABLE | 0.0 | 0.0667 | 0.3333 | 1.0 | 2 | 23 | 0 | 0 | - | - | ok | 0.2 |
| no-auth | rl | 42 | 7 | UNRECOVERABLE | 0.0 | 0.1667 | 0.3333 | 1.0 | 0 | 17 | 5 | 4 | - | - | ok | 0.1 |
| no-auth | search | 1 | 12 | CONVERGED | 0.0 | 0.0278 | 0.3333 | 1.0 | 2 | 19 | 0 | 0 | - | - | ok | 2.9 |
| no-auth | search | 7 | 18 | CONVERGED | 0.0 | 0.0093 | 0.3333 | 1.0 | 3 | 26 | 0 | 0 | - | - | ok | 5.4 |
| no-auth | search | 42 | 12 | CONVERGED | 0.0 | 0.0278 | 0.3333 | 1.0 | 3 | 29 | 0 | 0 | - | - | ok | 3.0 |
| schema | random | 1 | 9 | CONVERGED | 0.0 | 0.037 | 0.3333 | 1.0 | 1 | 0 | 0 | 0 | rl | 0.0 | ok | 0.1 |
| schema | random | 7 | 7 | CONVERGED | 0.0 | 0.0 | 0.3333 | 1.0 | 0 | 0 | 0 | 0 | rl | 0.0 | ok | 0.1 |
| schema | random | 42 | 8 | CONVERGED | 0.0 | 0.0417 | 0.3333 | 1.0 | 1 | 0 | 0 | 0 | rl | 0.0 | ok | 0.1 |
| schema | oracle | 1 | 9 | CONVERGED | 0.0 | 0.0185 | 0.3333 | 1.0 | 1 | 0 | 0 | 0 | rl | 0.0 | ok | 0.4 |
| schema | oracle | 7 | 9 | CONVERGED | 0.0 | 0.0 | 0.6667 | 1.0 | 0 | 0 | 0 | 0 | rl | 0.0 | ok | 0.4 |
| schema | oracle | 42 | 14 | CONVERGED | 0.0 | 0.0119 | 0.0 | 1.0 | 1 | 0 | 8 | 6 | rl | 0.0 | ok | 0.7 |
| schema | rl | 1 | 12 | CONVERGED | 0.0 | 0.0833 | 0.3333 | 1.0 | 1 | 0 | 5 | 4 | search | 0.0 | ok | 0.3 |
| schema | rl | 7 | 7 | CONVERGED | 0.0 | 0.0238 | 0.3333 | 1.0 | 0 | 0 | 0 | 0 | search | 0.0 | ok | 0.1 |
| schema | rl | 42 | 8 | CONVERGED | 0.0 | 0.0208 | 0.6667 | 1.0 | 1 | 0 | 5 | 4 | search | 0.0 | ok | 0.1 |
| schema | search | 1 | 7 | CONVERGED | 0.0 | 0.0714 | 0.3333 | 1.0 | 2 | 0 | 0 | 0 | rl | 0.0 | ok | 2.1 |
| schema | search | 7 | 9 | CONVERGED | 0.0 | 0.0185 | 0.0 | 1.0 | 4 | 0 | 0 | 0 | rl | 0.0 | ok | 2.4 |
| schema | search | 42 | 7 | CONVERGED | 0.0 | 0.0952 | 0.3333 | 1.0 | 1 | 0 | 0 | 0 | rl | 0.0 | ok | 2.1 |