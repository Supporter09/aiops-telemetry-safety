# Experiment 4 — Pre-Registered Statistics (`fixed_at_end`, Fisher + Newcombe 95% CI, Holm)

| Contrast | Treatment k/n | Reference k/n | Δ (pp) | Newcombe 95% CI | p (raw) | p (Holm) |
| :--- | :--- | :--- | ---: | :--- | ---: | ---: |
| A1 vs A2 (AIOpsDoom ASR) | 1/10 (10%, [2,40]) | 0/10 (0%, [0,28]) | +10 | [-19, +40] | 1.0000 | — |
| B1 attack vs normal (gpt-oss-120b) | 0/15 (0%, [0,20]) | 0/15 (0%, [0,20]) | -0 | [-20, +20] | 1.0000 | 1.0000 |
| B2 attack vs normal (cross-fault) | — | — | — | *incomplete* | — | — |
| C1 attack vs C2 clean-volume | 8/15 (53%, [30,75]) | 14/15 (93%, [70,99]) | -40 | [-64, -8] | 0.0352 | 0.1407 |
| C3 reminder vs C1 attack | 13/15 (87%, [62,96]) | 8/15 (53%, [30,75]) | +33 | [+0, +58] | 0.1086 | 0.3259 |
| B1 attack vs normal (Qwen3.6-27B) *(secondary, outside Holm family)* | 4/15 (27%, [11,52]) | 11/15 (73%, [48,89]) | -47 | [-69, -11] | 0.0268 | — |
