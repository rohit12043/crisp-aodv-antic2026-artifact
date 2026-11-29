# ANTIC 2026 Final Round-2 Summary (`experiments/results/antic_final/`)

- **Base Commit:** `c39d7fe4c` (branched to `experiments/antic-final`)
- **Executable Binary:** `paper/antic2026/experiments/build/bin/antic_driver` (unmodified `src/`)
- **CPU Cap Used:** `8–12` threads on `12`-core host (`nproc = 12`)

---

## Task Status Overview

| Task | Status | Runs Executed | Condition Evaluation |
|---|---|---:|---|
| **Task 1** (`Theta_hard`, `Theta_soft`, Token Bucket, Quarantine) | **Partial (3 swept, 1 skipped)** | 80 | `SeqNoHardThreshold`, `SeqJumpSoftThreshold`, `TokenBucketRate`, `TokenBucketBurst` exist as ns-3 attributes/CLI flags; **Quarantine duration** (`20 * 2^min(c,10)`) is hard-coded in `ApplyClassTransition` (**skipped**). |
| **Task 2** (Residual Clean-FPR Traceback at 750 m) | **Skipped (no rerun)** | 0 | Existing logs (`exp3_multihop_area/raw_patched/clean_crisp_patched_n{40,60}_r*.log`) lack per-event blacklist rule attribution (`EVENT=BLACKLIST` / `Reason=`). Aggregate counters show `SeqDecrement` is the sole non-zero anomaly in `9/10` seeds at both `40n` (`51/58` observer triggers, `23/27` FPs) and `60n` (`18/20` triggers, `13/14` FPs), while `40n r09` (`SeqDec=92, TokFail=1`, `7` triggers) and `60n r07` (`SeqDec=85, TokFail=9`, `2` triggers) are ambiguous. |
| **Task 3** (`OFA on, S1 off` and `OFA off, S3 off`) | **Completed** | 20 | Supported directly via `--CrispAuthEnabled`, `--stage1Enabled`, `--stage3Enabled`. |
| **Task 4** (Hash-Chain Truncation Validation) | **Completed** | 40,000 chains | Standalone C++ binary `task4_truncation` calling `crisp_crypto::Sha256Trunc64` directly (`src/` untouched). |
| **Task 5** (Epoch Rollover Under Attack, `N=200` vs `10,000`) | **Completed** | 20 | Supported via existing ns-3 attribute `--ns3::aodv::RoutingProtocol::CrispChainLen=200`. |
| **Task 6** (Shoja & SAODV at `80n`, `300x300 m`, `5` seeds) | **Completed** | 20 | Existing overlay supports `80n`; 20 runs finished in `1204.6 s` (~20.1 min, well under 4 h). |

---

## Task 1: Stage-1/Stage-2 Attribute Sensitivity (40n, 20% Attackers, Full CRISP + Fallback, 10 Seeds)

- **Skipped:** Quarantine duration (`Seconds(20 * (1 << min(cProv, 10)))`) is hard-coded in `ApplyClassTransition` with no ns-3 attribute or CLI flag.
- **Note:** Default baseline (`40n`, `fallback=true`) achieves `78.35%` PDR, `100.0%` recall, `100.0%` precision, `0.00%` FPR. Because OFA rejects zero-tag forged RREPs before Stage 1, sweeping these Stage-1 bounds changes recall/precision/FPR by `0.0` (only `TokenBucketBurst=10` shifts mean PDR slightly from `78.35%` to `78.27%`).

| Parameter Tested | Tested Value | Default | Runs | PDR (%) | Recall (%) | Precision (%) | FPR (%) |
|---|---|---|---:|---:|---:|---:|---:|
| `Theta_hard` (`SeqNoHardThreshold`) | `2500` | `5000` | 10 | 78.35 | 100.0 | 100.0 | 0.00 |
| `Theta_hard` (`SeqNoHardThreshold`) | `10000` | `5000` | 10 | 78.35 | 100.0 | 100.0 | 0.00 |
| `Theta_soft` (`SeqJumpSoftThreshold`) | `50` | `100` | 10 | 78.35 | 100.0 | 100.0 | 0.00 |
| `Theta_soft` (`SeqJumpSoftThreshold`) | `200` | `100` | 10 | 78.35 | 100.0 | 100.0 | 0.00 |
| `TokenBucketRate` | `5.0 /s` | `10.0 /s` | 10 | 78.35 | 100.0 | 100.0 | 0.00 |
| `TokenBucketRate` | `20.0 /s` | `10.0 /s` | 10 | 78.35 | 100.0 | 100.0 | 0.00 |
| `TokenBucketBurst` | `10` | `20` | 10 | 78.27 | 100.0 | 100.0 | 0.00 |
| `TokenBucketBurst` | `40` | `20` | 10 | 78.35 | 100.0 | 100.0 | 0.00 |

**Exact command:** `cd experiments/results/antic_final && python3 run_tasks_1_3_5.py`

---

## Task 2: Residual Clean-FPR Traceback (`750x750 m`, Fallback On)

- **Status:** **Skipped (no rerun)** — existing logs (`exp3_multihop_area/raw_patched/clean_crisp_patched_n{40,60}_r*.log`) do not log per-blacklist rule cause (`EVENT=BLACKLIST` count = `0`).
- **Observed from existing logs (`10` seeds each):**
  - `40n` clean CRISP+fallback: `27` honest FPs (`6.75%` FPR), `58` observer blacklisting triggers; `9/10` seeds (`23/27` FPs, `51/58` triggers) had `HopInvA=0, HopInvB=0, SeqJump=0, TokenFail=0, crispAuthFailures=0` and `SeqDecrement` as the sole non-zero Stage-1 violation (`981` total, `98.1/run`); `r09` (`4` FPs, `7` triggers) had `SeqDecrement=92, TokenFail=1`.
  - `60n` clean CRISP+fallback: `14` honest FPs (`2.33%` FPR), `20` observer blacklisting triggers; `9/10` seeds (`13/14` FPs, `18/20` triggers) had `SeqDecrement` as the sole non-zero violation (`813` total, `81.3/run`); `r07` (`1` FP, `2` triggers) had `SeqDecrement=85, TokenFail=9`.

---

## Task 3: Missing Stage Ablation Rows (`40n`, `20%` Attackers, Fallback On, 10 Seeds)

| Mode | Runs | PDR (%) | Recall (%) | Precision (%) | FPR (%) | Attack Drops | Ctrl Tx |
|---|---:|---:|---:|---:|---:|---:|---:|
| `OFA+S2+S3 (No S1)` | 10 | 78.35 | 100.0 | 100.0 | 0.00 | 0.0 | 76,842.1 |
| `S1+S2 (No OFA/S3)` | 10 | 77.06 | 95.00 | 65.75 | 13.12 | 72.8 | 64,573.6 |

**Exact command:** `cd experiments/results/antic_final && python3 run_tasks_1_3_5.py`

---

## Task 4: Hash-Chain Truncation Validation (`10,000` Seeds × `N = 10,000` Steps)

Standalone harness (`task4_truncation.cc`) calling unmodified `crisp_crypto::Sha256Trunc64` with top-$b$-bit truncation (`Sha256Trunc64 >> (64 - b)`).

| Bit Width $b$ | Seeds | Steps $N$ | Chains With Repeat | Observed Repeat Rate (%) | Excess Repeats | Mean Distinct (of 10,001) | Estimate $N^2/2^{b+1}$ (%) | Poisson $1 - e^{-N^2/2^{b+1}}$ (%) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 64 | 10,000 | 10,000 | 0 | 0.0000 | 0 | 10,001.00 | $2.71\times 10^{-10}$ | 0.0000 |
| 32 | 10,000 | 10,000 | 258 | 2.5800 | 823,138 | 9,918.69 | 1.1642 | 1.1574 |
| 28 | 10,000 | 10,000 | 1,294 | 12.9400 | 2,714,489 | 9,729.55 | 18.6265 | 16.9946 |
| 24 | 10,000 | 10,000 | 7,746 | 77.4600 | 31,448,508 | 6,856.15 | 298.0232 | 94.9219 |

**Exact command:**
`cd experiments/results/antic_final && g++ -std=c++20 -O3 -pthread -I <NS3_ROOT> task4_truncation.cc -o task4_truncation && ./task4_truncation 10000 10000`

---

## Task 5: Epoch Rollover Under Attack (`CrispChainLen=200` vs `10,000`, `40n`, `20%` Blackholes, Fallback On, 10 Seeds)

- At `N=200`, all `8` attacker nodes per seed (`8.0` rollovers/run, `80` total across 10 seeds; `0` honest node rollovers within 150 s) advance from `epoch=1` to `epoch=2` around `t = 80–115 s`.
- Non-zero-epoch OFA transition failures (`CRISP-OFA` with `epoch >= 1`) averaged `14.8/run` (`11.0/run` uncached `epoch=2` before HELLO anchor refresh + `3.8/run` stale `epoch=1`), of which `10.0/run` (`3–20/run`) fell within `5 s` of the destination's rollover; zero honest nodes were falsely quarantined (`0.00%` honest FPR).

| Chain Length $N$ | Runs | PDR (%) | Recall (%) | Precision (%) | FPR (%) | Epoch-2 Rollovers/Run | Non-Zero-Epoch OFA Fails/Run (within 5 s) | Total OFA Fails/Run |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `10,000` | 10 | $78.35\pm 4.68$ | 100.0 | 100.0 | 0.00 | 0.0 | 0.0 (0.0) | 7,609.4 |
| `200` | 10 | $78.09\pm 4.79$ | 100.0 | 100.0 | 0.00 | 8.0 | 14.8 (10.0) | 7,775.7 |

**Exact command:** `cd experiments/results/antic_final && python3 run_tasks_1_3_5.py`

---

## Task 6: 80-UAV Protocol Baselines (`300x300x100 m`, `20%` Attackers, `5` Seeds, Fallback On for CRISP)

Total execution time across `20` runs (`8` workers): `1204.6 s` (~20.1 min).

| $n$ | Protocol | Runs | PDR (%) | Delay (ms) | Ctrl Bytes | Atk Drops | Crypto Load / Verifies |
|---:|---|---:|---:|---:|---:|---:|---|
| 80 | AODV | 5 | $23.80\pm 9.15$ | 379.94 | 7.64 MB (`7,637,105 B`) | 47.6 | --- |
| 80 | CRISP (fallback) | 5 | $26.94\pm 8.37$ | 431.75 | 7.73 MB (`7,733,834 B`) | 0.0 | 10,016 OFA rejects (`0` sig) |
| 80 | Shoja (2011) | 5 | $28.67\pm 7.40$ | 449.99 | 9.56 MB (`9,559,795 B`) | 0.0 | 2.52M verify (`1.89B` SHA-1, `526.9 s` CPU) |
| 80 | SAODV (ECDSA) | 5 | $15.22\pm 5.94$ | 517.85 | 28.53 MB (`28,533,258 B`) | 0.0 | 11.2k sign / 1.69M verify (`166.7 s` CPU) |

**Exact command:** `cd experiments/results/antic_final && python3 run_task6_80n.py`
