#!/usr/bin/env python3
"""Experiment 4: Individual Stage 1/2/3 ablation (4A) and 4-parameter sensitivity sweep (4B).

All CRISP runs use IntermediateFallback=true ("CRISP-AODV with intermediate-reply fallback").
"""
from __future__ import annotations

import argparse
import concurrent.futures
import csv
import json
import math
import statistics
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

EXP4 = Path(__file__).resolve().parent
EXPERIMENTS = EXP4.parent
sys.path.insert(0, str(EXPERIMENTS / "common"))

import aodv_overlay  # noqa: E402
import build_env  # noqa: E402


def build_all() -> Path:
    build_env.prepare_base(overlay_fn=None, force_rebuild_aodv=False)
    bin_path = EXPERIMENTS / "build" / "bin" / "antic_driver"
    if not bin_path.exists():
        bin_path = build_env.compile_binary(EXPERIMENTS / "common" / "driver.cc", "antic_driver")
    return bin_path


def run_case(bin_path: Path, raw_dir: Path, spec: dict) -> dict:
    tag = spec["tag"]
    run_id = f"{tag}_r{spec['rngRun']}"
    out_csv = raw_dir / f"{run_id}.csv"
    log_path = raw_dir / f"{run_id}.log"
    if out_csv.exists() and out_csv.stat().st_size > 0:
        with out_csv.open() as f:
            rows = list(csv.DictReader(f))
        if len(rows) == 1:
            rows[0]["suite"] = spec["suite"]
            rows[0]["param"] = spec.get("param", "ablation")
            rows[0]["val"] = str(spec.get("val", ""))
            return rows[0]

    args = [
        str(bin_path),
        "--numNodes=40",
        "--numFlows=10",
        f"--simTime={spec.get('simTime', 150)}",
        f"--areaMax={spec.get('areaMax', 300)}",
        "--numGroups=2",
        "--colludersPerGroup=4",
        f"--attack={'true' if spec.get('attack', True) else 'false'}",
        "--enableCrisp=true",
        f"--CrispAuthEnabled={'true' if spec.get('crispAuth', True) else 'false'}",
        "--intermediateFallback=true",
        f"--stage1Enabled={'true' if spec.get('s1', True) else 'false'}",
        f"--stage2Enabled={'true' if spec.get('s2', True) else 'false'}",
        f"--stage3Enabled={'true' if spec.get('s3', True) else 'false'}",
        "--enableMobilityFilterAodv=false",
        "--dropRate=0.60",
        "--stealthAttack=false",
        f"--useValidTagReplay={'true' if spec.get('replay', False) else 'false'}",
        f"--ThetaSuspect={spec.get('theta', 0.6)}",
        f"--SeqQuorumPhiXCutoff={spec.get('phix', 0.2)}",
        f"--SeqQuorumWeight={spec.get('qw', 1.6)}",
        f"--SeqQuorumMinWeight={spec.get('qmin', 0.8)}",
        f"--rngRun={spec['rngRun']}",
        f"--tag={tag}",
        f"--outCsv={out_csv}",
    ]
    res = subprocess.run(args, capture_output=True, text=True, env=build_env.run_env())
    log_path.write_text(res.stdout + "\n--- STDERR ---\n" + res.stderr)
    if res.returncode != 0 or not out_csv.exists():
        raise RuntimeError(f"Case {run_id} failed ({res.returncode}):\n{res.stderr[:500]}")
    with out_csv.open() as f:
        rows = list(csv.DictReader(f))
    if len(rows) != 1:
        raise RuntimeError(f"Expected 1 CSV row for {run_id}, got {len(rows)}")
    rows[0]["suite"] = spec["suite"]
    rows[0]["param"] = spec.get("param", "ablation")
    rows[0]["val"] = str(spec.get("val", ""))
    return rows[0]


def aggregate(rows: list[dict]) -> list[dict]:
    grouped = defaultdict(list)
    for r in rows:
        grouped[(r["suite"], r["tag"], r["param"], r["val"])].append(r)

    fields = [
        "pdrPercent", "avgDelayMs", "throughputKbps", "attackDroppedPackets",
        "attackForgedReplies", "crispAuthFailures", "intermZeroTagCount",
        "tp", "fp", "precision", "recall", "fpr", "isolationLatencyS", "routeFlaps",
        "ctrlTxCount", "ctrlTxBytes",
    ]
    out = []
    for (suite, tag, param, val), grp in sorted(grouped.items()):
        entry = {"suite": suite, "tag": tag, "param": param, "val": val, "runs": len(grp)}
        for k in fields:
            vals = [float(x[k]) for x in grp]
            if any(math.isnan(v) or math.isinf(v) for v in vals):
                raise ValueError(f"Invalid float in {(tag, k)}")
            if k == "isolationLatencyS":
                det = [v for v in vals if v >= 0.0]
                entry[k] = round(statistics.mean(det), 2) if det else -1.0
            else:
                entry[k] = round(statistics.mean(vals), 2)
                if k in {"pdrPercent", "precision", "recall", "fpr"}:
                    entry[f"{k}_sd"] = round(statistics.stdev(vals), 2) if len(vals) > 1 else 0.0
        out.append(entry)
    return out


def build_specs(seeds: list[int]) -> list[dict]:
    specs = []
    # Stage 1-3 component ablations with OFA enabled and disabled.
    ablation_modes = [
        ("4a_std_full", dict(crispAuth=True, replay=False, s1=True, s2=True, s3=True, val="OFA+S1+S2+S3")),
        ("4a_std_no_s1", dict(crispAuth=True, replay=False, s1=False, s2=True, s3=True, val="OFA+S2+S3")),
        ("4a_std_no_s2", dict(crispAuth=True, replay=False, s1=True, s2=False, s3=True, val="OFA+S1+S3")),
        ("4a_std_no_s3", dict(crispAuth=True, replay=False, s1=True, s2=True, s3=False, val="OFA+S1+S2")),
        ("4a_std_ofa_only", dict(crispAuth=True, replay=False, s1=False, s2=False, s3=False, val="OFA_only")),
        ("4a_noofa_s123", dict(crispAuth=False, replay=False, s1=True, s2=True, s3=True, val="S1+S2+S3(NoOFA)")),
        ("4a_noofa_no_s1", dict(crispAuth=False, replay=False, s1=False, s2=True, s3=True, val="S2+S3(NoOFA)")),
        ("4a_noofa_no_s2", dict(crispAuth=False, replay=False, s1=True, s2=False, s3=True, val="S1+S3(NoOFA)")),
        ("4a_noofa_no_s3", dict(crispAuth=False, replay=False, s1=True, s2=True, s3=False, val="S1+S2(NoOFA)")),
    ]
    for tag, kw in ablation_modes:
        for r in seeds:
            specs.append({"suite": "4A", "tag": tag, "rngRun": r, **kw})

    # Parameter sensitivity sweeps around (0.6, 0.2, 1.6, 0.8).
    # Tested under Behavioral-only (CrispAuth=false) so quorum/window thresholds actively govern detection,
    # plus Full CRISP 750m clean check for ThetaSuspect FPR sensitivity.
    sweeps = [
        ("4b_noofa_theta_0.4", "ThetaSuspect", "0.4", dict(crispAuth=False, theta=0.4)),
        ("4b_noofa_theta_0.8", "ThetaSuspect", "0.8", dict(crispAuth=False, theta=0.8)),
        ("4b_noofa_phix_0.1", "SeqQuorumPhiXCutoff", "0.1", dict(crispAuth=False, phix=0.1)),
        ("4b_noofa_phix_0.3", "SeqQuorumPhiXCutoff", "0.3", dict(crispAuth=False, phix=0.3)),
        ("4b_noofa_qw_1.2", "SeqQuorumWeight", "1.2", dict(crispAuth=False, qw=1.2)),
        ("4b_noofa_qw_2.0", "SeqQuorumWeight", "2.0", dict(crispAuth=False, qw=2.0)),
        ("4b_noofa_qmin_0.5", "SeqQuorumMinWeight", "0.5", dict(crispAuth=False, qmin=0.5)),
        ("4b_noofa_qmin_1.0", "SeqQuorumMinWeight", "1.0", dict(crispAuth=False, qmin=1.0)),
        # Clean 750m check on ThetaSuspect with Full CRISP (fallback=true; 0.6 baseline from Exp 3 patched)
        ("4b_750m_clean_theta_0.4", "ThetaSuspect_750mClean", "0.4", dict(areaMax=750, attack=False, theta=0.4)),
        ("4b_750m_clean_theta_0.8", "ThetaSuspect_750mClean", "0.8", dict(areaMax=750, attack=False, theta=0.8)),
    ]
    for tag, p, v, kw in sweeps:
        for r in seeds:
            specs.append({"suite": "4B", "tag": tag, "param": p, "val": v, "rngRun": r, **kw})
    return specs


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()

    bin_path = build_all()
    if args.smoke:
        raw_dir = EXP4 / "raw_smoke"
        raw_dir.mkdir(parents=True, exist_ok=True)
        smoke_specs = [
            {"suite": "4A", "tag": "smoke_rep_full", "rngRun": 1, "simTime": 60, "replay": True, "s1": True, "s2": True, "s3": True},
            {"suite": "4A", "tag": "smoke_rep_nos1", "rngRun": 1, "simTime": 60, "replay": True, "s1": False, "s2": True, "s3": True},
            {"suite": "4A", "tag": "smoke_rep_nos2", "rngRun": 1, "simTime": 60, "replay": True, "s1": True, "s2": False, "s3": True},
            {"suite": "4A", "tag": "smoke_rep_nos3", "rngRun": 1, "simTime": 60, "replay": True, "s1": True, "s2": True, "s3": False},
        ]
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            rows = list(ex.map(lambda s: run_case(bin_path, raw_dir, s), smoke_specs))
        print(json.dumps(rows, indent=2))
        return

    raw_dir = EXP4 / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    specs = build_specs(list(range(1, 11)))
    rows = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(run_case, bin_path, raw_dir, s) for s in specs]
        for idx, fut in enumerate(concurrent.futures.as_completed(futs), 1):
            rows.append(fut.result())
            if idx % 20 == 0 or idx == len(specs):
                print(f"[EXP4] Completed {idx}/{len(specs)} runs", flush=True)

    rows.sort(key=lambda r: (r["suite"], r["tag"], int(r["rngRun"])))
    with (EXP4 / "exp4_all_runs.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    summary = aggregate(rows)
    (EXP4 / "exp4_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    with (EXP4 / "exp4_summary.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summary[0].keys()))
        w.writeheader()
        w.writerows(summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
