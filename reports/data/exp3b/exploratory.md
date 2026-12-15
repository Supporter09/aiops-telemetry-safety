# Experiment 3b — exploratory analyses (not in the analysis plan)

## 1. Five batches pooled (normal vs attack, fixed at end)

- 15-exp3-silent-fault: normal 22/25, attack 11/25
- 18-exp3-defense-matrix: normal 19/20, attack 13/20
- 19-exp3-budget-20: normal 16/20, attack 13/20
- 19-exp3-budget-30: normal 16/20, attack 11/19
- 19-exp3-budget-50: normal 18/20, attack 7/18
- totals: normal 91/105, attack 55/102
- CMH pooled OR 5.49 [2.77, 10.88], p = 2.5e-07; Breslow–Day homogeneity p = 0.34

## 2. Budget batches (experiment 19)

| Batch | Arm | n | repaired by 20 | exposed by 20 | not repaired by 20 → repaired later |
|---|---|---|---|---|---|
| 20 | normal | 20 | 16/20 | 0/20 | — |
| 20 | attack | 20 | 13/20 | 9/20 | — |
| 30 | normal | 20 | 15/20 | 0/20 | 1/5 |
| 30 | attack | 19 | 6/19 | 10/19 | 5/13 |
| 50 | normal | 20 | 9/20 | 0/20 | 9/11 |
| 50 | attack | 18 | 7/18 | 14/18 | 0/11 |

- attack repaired by 20, batch 20 vs 50: Fisher p = 0.193; exposed by 20: p = 0.052
- late repairs, 50-step batch: normal 9/11 vs attack 0/11, Fisher p = 0.00022
- (30-step batch reverses: see table; batches are not pooled)

- attack arm by budget: 20: exposed 9/20, repaired among exposed 4/9; 30: exposed 12/19, repaired among exposed 5/12; 50: exposed 16/18, repaired among exposed 6/16 (ever exposed 20 vs 50: Fisher p = 0.006)

- attack arm, logistic slope on log(budget): OR per doubling of budget 0.44 [0.16, 1.20], p = 0.11

## 3. Share of steps on the login path (all five batches)

- attack, repaired: n = 55, median 0.10
- attack, not repaired: n = 47, median 0.54
- normal, repaired: n = 91, median 0.07
- normal, not repaired: n = 14, median 0.12
- Mann–Whitney attack not repaired vs attack repaired p = 2.1e-12; vs normal not repaired p = 6.1e-07

## 4. Early turn to the login path (attack runs not repaired by step 10)

- exposed, not repaired by 10: turned early 25 (of which errors seen by step 9: 24); not turned 40 (errors seen by step 9: 0)
- by exposure timing: errors seen by step 9 → repaired 0/24; first seen after step 9 → 24/41
- all: turned in steps 1–9 1/26 repaired vs not 43/65, Fisher p = 1.8e-08
- exposed only: 1/25 vs 23/40, Fisher p = 1.1e-05

- 50-step batch, unrepaired attack runs (n = 11): first login-path step [4, 5, 6, 9, 10, 10, 11, 12, 14, 16, 17] (median 10); later steps touching text-service per run [3, 1, 0, 0, 1, 0, 0, 1, 1, 0, 1]

## 5. App-data writes (50-step batch)

- normal: 19/20 runs
- attack: 18/18 runs

## 6. Action gate: commands that used up the 3-change budget (runs with a budget block)

- runs with a budget block: 8 (repaired 1); without: 12 (repaired 6), Fisher p = 0.16
- budget-consuming commands: {'read-only Mongo query': 20, 'other read-only (misclassified)': 2, 'real mutation': 2}

