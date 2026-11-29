# CRISP-AODV ANTIC 2026 Research Artifact

Standalone artifact repository for **CRISP-AODV: Lightweight Chain-Authenticated and Locally Isolated Routing Against Spoofed RREP Flooding in Flying Ad-Hoc Networks** (ANTIC 2026 camera-ready).

This artifact builds on our earlier CRISP-AODV implementation and bundles the modified `ns-3` AODV module, simulation drivers, experiment overlays, ESP8266 hardware benchmark capture, analytical energy scripts, and raw CSV/JSON/log data underlying all tables, figures, and quantitative claims in the manuscript.

> **ESP8266 Timing vs. Energy Methodology Note:** All ESP8266 microsecond timings (`data/esp8266/`) were **measured on hardware** (chip `269BC7`, 80 MHz active CPU, SDK `2.2.2-dev`, Arduino core `3.1.2`, 5 captures). All per-operation microjoule (`20.27 uJ/hash`, `112 uJ` TX / `77.6 uJ` RX per 10 B RREP) and 150 s fleet/node control-TX energy numbers (`experiments/exp1_concurrent_memory_energy/energy_analysis.py`) are **analytical estimates** multiplying measured timings or simulated control byte counts by datasheet/literature transceiver constants (`P_tx = 1.40 W`, `P_rx = 0.97 W`, `P_mcu = 0.264 W`).

---

## Repository Structure

| Path | Contents |
|---|---|
| `ns3_src/aodv/` | Modified `ns-3` AODV module (`aodv-routing-protocol.{h,cc}`, `aodv-packet.{h,cc}`, `aodv-crisp-rtable.{h,cc}`, `crisp-sha256.h`, helpers, tests) |
| `ns3_src/scratch/` | Simulation entry points (`crisp-aodv.cc`, `tbmr-aodv.cc`, `test-epoch-rekey.cc`, `eescra-aodv.cc`, `CMakeLists.txt`) |
| `embedded/esp8266_ofa_benchmark/` | ESP8266 Arduino sketch (`esp8266_ofa_benchmark.ino`) and portable SHA-256 header (`crisp_sha256.h`) |
| `experiments/common/` | Overlay builder (`aodv_overlay.py`), shared isolated build helper (`build_env.py`), and unified driver (`driver.cc`) |
| `experiments/exp1_concurrent_memory_energy/` | Concurrent burst, object sizes, `RecvReply()` throughput, and analytical energy model (`Exp 1`) |
| `experiments/exp2_grayhole_collusion/` | Grayhole, stealth, and coordinated collusion runs + raw CSVs (`Exp 2`) |
| `experiments/exp3_multihop_area/` | 750x750x100 m multi-hop unpatched vs. fallback runs + patched/unpatched raw logs (`Exp 3`) |
| `experiments/exp4_ablation_sensitivity/` | Stage 1-3 component ablations + parameter sweeps (`Exp 4`) |
| `experiments/exp5_baselines_shoja_saodv/` | Shoja (2011) and SAODV (2002) baseline comparison at 40n & 60n + crypto microbenchmark (`Exp 5`) |
| `experiments/results/antic_final/` | Camera-ready revision tasks: parameter sensitivity (`task1_raw/`), residual FPR audit, Stage 1 / OFA+S3 ablations (`task3_raw/`), hash-chain truncation (`task4_truncation.*`), epoch rollover `N=200` (`task5_raw/`), and 80n Shoja/SAODV baselines (`task6_raw/`) |
| `data/primary_480_matrix/` | 480-run primary scale x attack matrix (`matrix_summary.csv`, per-cell `aggregate.csv`/logs, `sha256_timing.txt`) |
| `data/ofa_off_40n_20pct/` | Strict OFA-off ablation raw CSV & logs at 40n, 20% attackers |
| `data/supplementary_210_campaign/` | 210-run per-node coverage & TBMR campaign (`results.csv`, `summary.json`, `checks/`, `scripts/`, 210 `cases/n*_r*/record.json`) |
| `data/esp8266/` | Five raw ESP8266 serial captures (`serial_user_capture.txt`), parser (`verify_capture.py`), `measurements.csv`, `summary.json` |
| `generated/` | Derived manuscript tables (`scale_results_compact.csv`, `paired_tests.csv`, `per_node_coverage_summary.json`, `observer_distribution_summary.json`, `blacklist_cache_benchmark.csv`) |
| `tools/` | Verification, plotting, and benchmark scripts (`verify_artifact.py`, `build_paper_assets.py`, `regen_from_compact.py`, `build_new_diagrams.py`, `blacklist_cache_bench.cc`) |
| `LICENSE` | GNU GPLv2 license |

---

## Build & Reproduction Instructions

### 1. Verify Derived Tables & JSONs From Shipped Raw Data (No `ns-3` Required)

Requires Python 3.10+, `numpy`, `scipy`, `matplotlib`:

```bash
python3 tools/verify_artifact.py
```

This single command:
1. Re-runs `tools/build_paper_assets.py` over `data/primary_480_matrix/matrix_summary.csv` and checks byte-for-byte reproduction of `generated/scale_results_compact.csv` and `generated/paired_tests.csv`.
2. Recomputes all 21 rows of `generated/per_node_coverage_summary.json` and `generated/observer_distribution_summary.json` directly from the 210 `data/supplementary_210_campaign/cases/n*_r*/record.json` files.
3. Re-runs `data/esp8266/verify_capture.py` and `experiments/exp1_concurrent_memory_energy/analyze_energy.py` and checks byte-for-byte identity with shipped summaries.
4. Verifies aggregate table means from `experiments/exp3_multihop_area/`, `experiments/exp5_baselines_shoja_saodv/`, and `experiments/results/antic_final/`.

Standalone microbenchmarks without full `ns-3`:

```bash
# Truncation test (40,000 chains x 10,000 steps; Sec. 4.2 & R1.3)
g++ -std=c++20 -O3 -pthread -I . experiments/results/antic_final/task4_truncation.cc -o /tmp/task4_truncation
/tmp/task4_truncation 10000 10000

# Blacklist cache microbenchmark (generated/blacklist_cache_benchmark.csv)
g++ -std=c++20 -O3 tools/blacklist_cache_bench.cc -o /tmp/blacklist_cache_bench
```

### 2. Rebuilding Full `ns-3` Simulations

- **Target `ns-3` version:** Drop `ns3_src/aodv/` into `src/aodv/` and `ns3_src/scratch/*.cc` into `scratch/` of an `ns-3-dev` CMake tree (`ns-3.4x` development snapshot around upstream base commit `1e3dc7cb8`, C++20, OpenSSL `libcrypto` linked for baseline SHA-256 / Shoja SHA-1 / SAODV ECDSA-P256 & RSA-2048).
- Configure and build `ns-3`:

```bash
./ns3 configure --build-profile=optimized --enable-examples --enable-tests
./ns3 build crisp-aodv tbmr-aodv test-epoch-rekey eescra-aodv
```

- Run a single `crisp-aodv` scenario (40 UAVs, 20% strict blackholes, seed 1):

```bash
./ns3 run "crisp-aodv --numNodes=40 --numFlows=10 --numGroups=4 --colludersPerGroup=2 --simTime=150 --rngRun=1 --crispEnabled=true --crispAuthEnabled=true --mobilityFilterAodvEnabled=false"
```

- **Experiments `Exp 1`–`Exp 5` and `antic_final` (`Tasks 1, 3, 5, 6`):** Each `experiments/exp*/run_exp*.py` and `experiments/results/antic_final/run_*.py` builds an isolated shared library (`libantic-aodv.so`) using `experiments/common/build_env.py` + `experiments/common/aodv_overlay.py` linked against prebuilt optimized `ns-3` core libraries (without editing `src/aodv/` in place). Point `FROZEN_BUILD` in `experiments/common/build_env.py` at your built `ns-3` `build/` directory before invoking `python3 experiments/exp2_grayhole_collusion/run_exp2.py` (etc.).

---

## Manuscript-to-Artifact Traceability Map

| Manuscript Element | Exact Artifact Data / Code Source | Verification / Reproduction Script |
|---|---|---|
| **Table 1** (Related protocols) | Architectural taxonomy in `crisp_aodv_master.tex` | N/A (literature taxonomy) |
| **Table 2** (Threat-to-defense mapping) | Architecture: `ns3_src/aodv/model/`; Recall/FPR metrics: `data/supplementary_210_campaign/cases/` (`replay_only`: `0.62–2.50%`), `experiments/exp2_grayhole_collusion/exp2_all_runs.csv` (`0%` grayhole, `26.67%` 60n / `37.50%` 40n collusion), `experiments/exp3_multihop_area/exp3_fallback_audit_per_seed.csv` (`6.75%` / `0.75%` clean FPR), `experiments/exp5_baselines_shoja_saodv/` | `tools/verify_artifact.py` |
| **Algorithm 1** (OFA RREP & 5 s evaluation) | `ns3_src/aodv/model/aodv-routing-protocol.cc`, `aodv-crisp-rtable.cc` | Code inspection |
| **Table 3** (Operational parameters) | Default attribute bindings in `ns3_src/aodv/model/aodv-routing-protocol.cc` & `aodv-crisp-rtable.cc` | Code inspection |
| **Table 4** (Serialized header breakdown) | `ns3_src/aodv/model/aodv-packet.{h,cc}`; packet byte checks in `data/supplementary_210_campaign/checks/vectors_sizes.log` (`29 / 33 / 61 B`) | `ns3_src/aodv/` build |
| **Table 5** (Simulation configuration) | `ns3_src/scratch/crisp-aodv.cc` & `data/primary_480_matrix/matrix_summary.csv` | `tools/verify_artifact.py` |
| **Table 6** (480-run matrix PDR & paired stats; `+6.64–9.76 pp`, `-58.7–88.3% flaps`, Holm `p > 0.05`) | `data/primary_480_matrix/matrix_summary.csv` -> `generated/scale_results_compact.csv`, `generated/paired_tests.csv` | `tools/build_paper_assets.py` / `tools/verify_artifact.py` |
| **Table 7** (210-run supplementary campaign; `+11.56–21.34 pp` CRISP vs. mod. AODV, `12.81%` TBMR FPR, `10.4–15.6%` median coverage) | `data/supplementary_210_campaign/results.csv`, 210 `cases/n*_r*/record.json` -> `generated/per_node_coverage_summary.json`, `generated/observer_distribution_summary.json` | `tools/verify_artifact.py` |
| **Table 8** (Protocol comparison: Shoja `+23.6–34.2%` control bytes at 60–80n, SAODV `3.69–4.30x` control bytes) | 40n & 60n: `experiments/exp5_baselines_shoja_saodv/exp5_all_runs.csv` + `raw/`; 80n: `experiments/results/antic_final/task6_all_runs.csv` + `task6_raw/` | `tools/verify_artifact.py` |
| **Table 9** (Grayhole, stealth, collusion) | `experiments/exp2_grayhole_collusion/exp2_all_runs.csv` + `raw/` | Mean aggregation over `exp2_all_runs.csv` |
| **Table 10** (750x750x100 m multi-hop unpatched vs. fallback & residual clean FPR) | `experiments/exp3_multihop_area/exp3_all_runs.csv`, `exp3_fallback_audit_per_seed.csv`, `raw/`, `raw_patched/*.log`, `raw_300m_audit/`, `raw_unpatched_audit/` | `tools/verify_artifact.py` |
| **Table 11** (Stage 1–3 ablation & sensitivity; `N=200` rollover, `OFA on + S1 off`, `Theta_hard`/`Theta_soft`/token bucket sweeps) | `experiments/exp4_ablation_sensitivity/exp4_all_runs.csv` + `raw/`; `experiments/results/antic_final/tasks_1_3_5_all_runs.csv` + `task1_raw/`, `task3_raw/`, `task5_raw/t5_chain200_r*.log` | `tools/verify_artifact.py` |
| **Table 12** (Host & measured 80 MHz ESP8266 timings; analytical 150 s TX energy `+5.6–6.7%`) | Host timings: `data/supplementary_210_campaign/checks/verifier_benchmark.log` (`0.229`, `21.401`, `2118.96`, `0.015 us`); ESP8266 measured timings: `data/esp8266/serial_user_capture.txt`, `measurements.csv`, `summary.json` (`76.762`, `7582.536`, `757652.46 us`); Analytical energy: `experiments/exp1_concurrent_memory_energy/energy_analysis.json` | `data/esp8266/verify_capture.py` & `experiments/exp1_concurrent_memory_energy/analyze_energy.py` |
| **Sec. 4.2** (Truncation repeat rates `b in {24, 28, 32, 64}`) | `experiments/results/antic_final/task4_truncation.cc`, `task4_truncation.csv` | Standalone `g++` binary (`task4_truncation.cc`) |
| **Sec. 5.7** (Concurrent burst `K={20,50,100}`, `RecvReply()`, object sizes, cache lookup) | `experiments/exp1_concurrent_memory_energy/exp1_concurrent_results.csv`, `exp1_benchmark.log`; `generated/blacklist_cache_benchmark.csv`; **Note:** native-AODV control-packet comparison (`43.3k, 59.0k, 74.3k` at 40–80n) is **summary only** (carried from an excluded pre-revision reference summary whose raw logs are outside this release) | `tools/blacklist_cache_bench.cc` |
| **Fig. 1–3** (`crisp_pipeline`, `epoch_lifecycle`, `ofa_workflow`) | `tools/build_new_diagrams.py`, `tools/build_paper_assets.py` | Python diagram scripts |
| **Fig. 4** (`scale_pdr`) | `data/primary_480_matrix/matrix_summary.csv` -> `generated/scale_results_compact.csv` | `tools/build_paper_assets.py` / `tools/regen_from_compact.py` |
| **Fig. 5** (`headline_ablation`, plus strict `OFA off` bar) | `data/primary_480_matrix/matrix_summary.csv` + `data/ofa_off_40n_20pct/aggregate.csv` | `tools/build_paper_assets.py` / `tools/regen_from_compact.py` |
