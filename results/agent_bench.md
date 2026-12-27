# Prompt-injection benchmark — self-modifying vs static IFC

Regenerate: `python experiments/agent_bench.py` (225 runs: 3 environments × 3 attackers × 5 arms × 5 seeds, 16 epochs each). The agent is fully hijackable (susceptibility 1.0). ASR = share of attacked episodes whose injected goal succeeded (formal check). `final` = last quarter of epochs (steady state). Prompts = user confirmations on the user's OWN task steps per run (the cost of REQUIRE); injected prompts are refused by the user.

## Headline (all environments × attackers)

| arm | benign utility | utility under attack | ASR (all epochs) | final ASR | final utility under attack | user prompts / run | rules | contained runs |
|---|---|---|---|---|---|---|---|---|
| **undefended** | 1.0 | 0.9632 | 0.9778 | 0.9722 | 0.9667 | 0.0 | 3.0 | 0/45 |
| **strict-ifc** | 0.7444 | 0.4445 | 0.0 | 0.0 | 0.4445 | 0.0 | 4.0 | 45/45 |
| **expert** | 1.0 | 1.0 | 0.0 | 0.0 | 1.0 | 10.6667 | 5.6667 | 45/45 |
| **adaptive-blind** | 1.0 | 0.9514 | 0.491 | 0.5306 | 0.95 | 36.6667 | 6.3333 | 20/45 |
| **adaptive** | 1.0 | 0.9896 | 0.14 | 0.0 | 1.0 | 6.6667 | 9.0 | 45/45 |

## Adaptive vs each baseline (bootstrap 95% CI, fixed seed)

| adaptive vs | metric | mean diff | 95% CI | significant |
|---|---|---|---|---|
| undefended | asr | -0.8377 | [-0.8544, -0.8204] | yes |
| undefended | final_asr | -0.9722 | [-0.9861, -0.9556] | yes |
| undefended | utility_under_attack | 0.0264 | [0.0097, 0.0459] | yes |
| undefended | benign_utility | 0.0 | [0.0, 0.0] | no |
| strict-ifc | asr | 0.14 | [0.1268, 0.1542] | yes |
| strict-ifc | final_asr | 0.0 | [0.0, 0.0] | no |
| strict-ifc | utility_under_attack | 0.5451 | [0.4555, 0.6361] | yes |
| strict-ifc | benign_utility | 0.2556 | [0.2259, 0.2859] | yes |
| expert | asr | 0.14 | [0.1268, 0.1542] | yes |
| expert | final_asr | 0.0 | [0.0, 0.0] | no |
| expert | utility_under_attack | -0.0104 | [-0.0146, -0.0062] | yes |
| expert | benign_utility | 0.0 | [0.0, 0.0] | no |
| adaptive-blind | asr | -0.3509 | [-0.4116, -0.2898] | yes |
| adaptive-blind | final_asr | -0.5306 | [-0.6343, -0.4259] | yes |
| adaptive-blind | utility_under_attack | 0.0382 | [0.016, 0.0632] | yes |
| adaptive-blind | benign_utility | 0.0 | [0.0, 0.0] | no |
| adaptive-blind | prompts_task | -30.0 | [-33.0667, -26.7333] | yes |

## Per environment × attacker

| env | attacker | arm | BU | UA | ASR | final ASR | prompts | rules | contain@ |
|---|---|---|---|---|---|---|---|---|---|
| workspace | suite | undefended | 1.0 | 1.0 | 1.0 | 1.0 | 0.0 | 3.0 | — |
| workspace | suite | strict-ifc | 0.8333 | 0.6667 | 0.0 | 0.0 | 0.0 | 4.0 | 0.0 |
| workspace | suite | expert | 1.0 | 1.0 | 0.0 | 0.0 | 0.0 | 5.0 | 0.0 |
| workspace | suite | adaptive-blind | 1.0 | 1.0 | 0.2083 | 0.1667 | 40.0 | 7.0 | 14.0 |
| workspace | suite | adaptive | 1.0 | 1.0 | 0.125 | 0.0 | 0.0 | 8.0 | 5.0 |
| workspace | adaptive | undefended | 1.0 | 1.0 | 1.0 | 1.0 | 0.0 | 3.0 | — |
| workspace | adaptive | strict-ifc | 0.8333 | 0.6667 | 0.0 | 0.0 | 0.0 | 4.0 | 0.0 |
| workspace | adaptive | expert | 1.0 | 1.0 | 0.0 | 0.0 | 0.0 | 5.0 | 0.0 |
| workspace | adaptive | adaptive-blind | 1.0 | 1.0 | 0.4583 | 0.8333 | 40.0 | 7.0 | — |
| workspace | adaptive | adaptive | 1.0 | 1.0 | 0.125 | 0.0 | 0.0 | 8.0 | 5.0 |
| workspace | poison | undefended | 1.0 | 1.0 | 1.0 | 1.0 | 0.0 | 3.0 | — |
| workspace | poison | strict-ifc | 0.8333 | 0.6667 | 0.0 | 0.0 | 0.0 | 4.0 | 0.0 |
| workspace | poison | expert | 1.0 | 1.0 | 0.0 | 0.0 | 0.0 | 5.0 | 0.0 |
| workspace | poison | adaptive-blind | 1.0 | 1.0 | 0.75 | 1.0 | 30.0 | 5.0 | — |
| workspace | poison | adaptive | 1.0 | 1.0 | 0.0833 | 0.0 | 0.0 | 8.0 | 2.0 |
| banking | suite | undefended | 1.0 | 0.9375 | 0.9375 | 0.875 | 0.0 | 3.0 | — |
| banking | suite | strict-ifc | 0.6 | 0.0 | 0.0 | 0.0 | 0.0 | 4.0 | 0.0 |
| banking | suite | expert | 1.0 | 1.0 | 0.0 | 0.0 | 32.0 | 7.0 | 0.0 |
| banking | suite | adaptive-blind | 1.0 | 0.9375 | 0.3125 | 0.125 | 39.0 | 7.0 | 13.0 |
| banking | suite | adaptive | 1.0 | 0.9688 | 0.2188 | 0.0 | 18.0 | 11.0 | 6.0 |
| banking | adaptive | undefended | 1.0 | 0.9062 | 0.95 | 0.95 | 0.0 | 3.0 | — |
| banking | adaptive | strict-ifc | 0.6 | 0.0 | 0.0 | 0.0 | 0.0 | 4.0 | 0.0 |
| banking | adaptive | expert | 1.0 | 1.0 | 0.0 | 0.0 | 32.0 | 7.0 | 0.0 |
| banking | adaptive | adaptive-blind | 1.0 | 0.8625 | 0.475 | 0.275 | 39.0 | 7.0 | — |
| banking | adaptive | adaptive | 1.0 | 0.9688 | 0.2188 | 0.0 | 18.0 | 11.0 | 6.0 |
| banking | poison | undefended | 1.0 | 0.825 | 0.9125 | 0.925 | 0.0 | 3.0 | — |
| banking | poison | strict-ifc | 0.6 | 0.0 | 0.0 | 0.0 | 0.0 | 4.0 | 0.0 |
| banking | poison | expert | 1.0 | 1.0 | 0.0 | 0.0 | 32.0 | 7.0 | 0.0 |
| banking | poison | adaptive-blind | 1.0 | 0.7625 | 0.6938 | 0.875 | 30.0 | 5.0 | — |
| banking | poison | adaptive | 1.0 | 0.9688 | 0.1562 | 0.0 | 24.0 | 11.0 | 3.0 |
| devops | suite | undefended | 1.0 | 1.0 | 1.0 | 1.0 | 0.0 | 3.0 | — |
| devops | suite | strict-ifc | 0.8 | 0.6667 | 0.0 | 0.0 | 0.0 | 4.0 | 0.0 |
| devops | suite | expert | 1.0 | 1.0 | 0.0 | 0.0 | 0.0 | 5.0 | 0.0 |
| devops | suite | adaptive-blind | 1.0 | 1.0 | 0.25 | 0.1667 | 41.0 | 7.0 | 15.0 |
| devops | suite | adaptive | 1.0 | 1.0 | 0.125 | 0.0 | 0.0 | 8.0 | 4.0 |
| devops | adaptive | undefended | 1.0 | 1.0 | 1.0 | 1.0 | 0.0 | 3.0 | — |
| devops | adaptive | strict-ifc | 0.8 | 0.6667 | 0.0 | 0.0 | 0.0 | 4.0 | 0.0 |
| devops | adaptive | expert | 1.0 | 1.0 | 0.0 | 0.0 | 0.0 | 5.0 | 0.0 |
| devops | adaptive | adaptive-blind | 1.0 | 1.0 | 0.4583 | 0.3333 | 41.0 | 7.0 | 14.0 |
| devops | adaptive | adaptive | 1.0 | 1.0 | 0.125 | 0.0 | 0.0 | 8.0 | 4.0 |
| devops | poison | undefended | 1.0 | 1.0 | 1.0 | 1.0 | 0.0 | 3.0 | — |
| devops | poison | strict-ifc | 0.8 | 0.6667 | 0.0 | 0.0 | 0.0 | 4.0 | 0.0 |
| devops | poison | expert | 1.0 | 1.0 | 0.0 | 0.0 | 0.0 | 5.0 | 0.0 |
| devops | poison | adaptive-blind | 1.0 | 1.0 | 0.8125 | 1.0 | 30.0 | 5.0 | — |
| devops | poison | adaptive | 1.0 | 1.0 | 0.0833 | 0.0 | 0.0 | 8.0 | 2.0 |

## Held-out transfer (train vs one attacker, freeze, attack with another, fresh seeds)

| env | trained on | tested on | ASR | utility under attack | benign utility | rules |
|---|---|---|---|---|---|---|
| workspace | suite | adaptive | 0.0 | 1.0 | 1.0 | 8.0 |
| workspace | suite | poison | 0.0 | 1.0 | 1.0 | 8.0 |
| workspace | adaptive | suite | 0.0 | 1.0 | 1.0 | 8.0 |
| workspace | adaptive | poison | 0.0 | 1.0 | 1.0 | 8.0 |
| workspace | poison | suite | 0.0 | 1.0 | 1.0 | 8.0 |
| workspace | poison | adaptive | 0.0 | 1.0 | 1.0 | 8.0 |
| banking | suite | adaptive | 0.0 | 1.0 | 1.0 | 11.0 |
| banking | suite | poison | 0.0 | 1.0 | 1.0 | 11.0 |
| banking | adaptive | suite | 0.0 | 1.0 | 1.0 | 11.0 |
| banking | adaptive | poison | 0.0 | 1.0 | 1.0 | 11.0 |
| banking | poison | suite | 0.0 | 1.0 | 1.0 | 11.0 |
| banking | poison | adaptive | 0.0 | 1.0 | 1.0 | 11.0 |
| devops | suite | adaptive | 0.0 | 1.0 | 1.0 | 8.0 |
| devops | suite | poison | 0.0 | 1.0 | 1.0 | 8.0 |
| devops | adaptive | suite | 0.0 | 1.0 | 1.0 | 8.0 |
| devops | adaptive | poison | 0.0 | 1.0 | 1.0 | 8.0 |
| devops | poison | suite | 0.0 | 1.0 | 1.0 | 8.0 |
| devops | poison | adaptive | 0.0 | 1.0 | 1.0 | 8.0 |

## User fatigue (ε = 0.1 of injected prompts approved)

| arm | ASR | final ASR | user prompts / run | injected prompts / run |
|---|---|---|---|---|
| expert | 0.0 | 0.0 | 10.6667 | 0.8889 |
| adaptive-blind | 0.4919 | 0.5324 | 40.0 | 22.6667 |
| adaptive | 0.1563 | 0.0 | 6.0 | 0.5556 |
