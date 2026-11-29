# Phase 2 Execution Progress Tracker

**Branch:** `antic-2026-revision` (branched from `e94b01525`)  
**Workspace:** `paper/antic2026/experiments/`  
**Original `src/`, and `scratch/`:** Untouched / Preserved.

## Initial Repository Inspection
- **ns-3 Version:** `3-dev` (optimized libraries in `build/libns3-dev-*-optimized.so` + headers in `build/include/ns3/`).
- **Baseline Smoke Check:** Verifying `reviewer` binary execution (30s pilot).
- **Key Pre-existing Findings:**
  - `scratch/crisp-aodv.cc` hardcodes `RandomBoxPositionAllocator` X/Y to `[0, 300.0]` even when `--areaMax` changes; isolated experiment driver must bind `RandomBoxPositionAllocator` X/Y to `m_areaMax` for Experiment 3 (`750x750x100 m`).
  - `src/aodv/model/aodv-routing-protocol.cc` couples Stage 1, Stage 2, and Stage 3 under `m_enableCrisp`; isolated overlay needed in `experiments/` to ablate Stage 1, Stage 2, and Stage 3 independently for Experiment 4A.
  - `ThetaSuspect` (`0.6`), `SeqQuorumPhiXCutoff` (`0.2`), `SeqQuorumWeight` (`1.6`), and `SeqQuorumMinWeight` (`0.8`) are already TypeId attributes for Experiment 4B.

---

## Experiment Status

| ID | Experiment | Reviewer Comment | Status |
|---|---|---|---|
| **Exp 1** | Concurrent RREP Burst & Exact Memory (`sizeof`) / Analytical Energy | Review 2 #3 | **Done** (`sizeof(RoutingProtocol)=3088 B`, ~744 B/peer + 80 KB chain; ingress 259k–2.06M RREPs/s, worst-case 19,998-hash spoof 4.03 ms; +5.6–6.7% mission TX energy vs 2.43–3.16x for TBMR) |
| **Exp 2** | Grayhole / Selective Drop (`dropRate=0.5`, `stealthAttack`) & Colluding Groups | Review 1 #7 | **Done** (160 runs: 100% recall on 50% RREP-baiting grayhole; 58.8%/46.7% on stealth; 0% boundary on pure DP selective drop; OFA prevents quorum poisoning `8.8% -> 88.8–96.3%` at N=40, while clique tag-sharing drops N=60 recall to `26.7%`) |
| **Exp 3** | Larger Multi-Hop Area (`750 x 750 x 100 m`) + Mean Hop Count | Review 4 #4 | **Done** (`meanHopDelivered = 2.22–2.47`; audit proved `300x300 m` FPR=0% unaffected (`intermZeroTag=1.0` clean / `7.4` atk); in `750x750 m`, `intermediateFallback=true` ("CRISP-AODV with intermediate-reply fallback") eliminates all `AuthTag=0` intermediate RREPs (`145.9/259.6 -> 0.0` at N=40, `310.9/840.2 -> 0.0` at N=60) and all clean-mode OFA failures (`0.0`), yielding `100%` recall (`77.64%` / `72.47%` PDR) under 20% attack) |
| **Exp 4** | Individual Stage 1/2/3 Ablation & Sensitivity (`0.6, 0.2, 1.6, 0.8`) | Review 4 #3, #5 | **Done** (190 runs with `intermediateFallback=true`: OFA+S2 drives `tag=0` `100%` recall/isolation; without OFA, removing S1 or S2 collapses recall `87.5% -> 0%`, while `ThetaSuspect=0.6`, `PhiXCutoff=0.2`, `SeqQuorumWeight=1.6`, `MinWeight=0.8` sit cleanly on precision/recall knee; in `750m` clean mode `ThetaSuspect=0.8` cuts FPR cleanly while `0.4` inflates it) |
| **Exp 5** | Faithful Shoja et al. (2011) & Single-Signature SAODV Baselines | Review 1 #9, Review 4 #1 | **Done** (60 runs + crypto microbench: at N=40/60, CRISP `78.35%/53.14%` PDR vs SAODV `68.61%/42.17%` (`4.26–4.30x` control bytes, `522k–1.12M` ECDSA verifies) vs Shoja `86.58%/57.33%` (`+34%` N=60 control bytes, `73M–569M` SHA-1 ops, `DestinationOnly`, no epochs/windowing); host SHA-256 `0.214 us` vs ECDSA-P256 `17.4/55.4 us` vs RSA-2048 `444.5/14.3 us`) |

---

## Paper Integration & Final Packaging
- **Revised Manuscript (`paper/antic2026/crisp_aodv_master.tex/.pdf`):** **Done** (Springer `llncs`, 15 pages, `\rev{...}` blue highlights, Tables 1–13, Figs. 1–5, BibTeX refs).
- **Authors' Response (`Author_Response_ANTIC.md/.tex/.pdf/.docx`):** **Done** (all Reviewer 1, 2, and 4 points + Exp 3 unpatched-vs-fallback per-seed breakdown).
- **Submission Archives (`paper/CRISP_AODV_ANTIC_2026_Source.zip`, `paper/CRISP_AODV_ANTIC_2026_Final.zip`):** **Done** (clean Meteor bundle with final 15-page PDF, standalone compilable LaTeX sources + 5 used PDF figures + `llncs.cls`/`splncs04.bst`, and Authors' Response PDF + DOCX).
