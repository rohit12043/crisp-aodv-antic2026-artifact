#!/usr/bin/env python3
"""Experiment 3: Larger multi-hop arena (750 x 750 x 100 m) with hop-count instrumentation."""
from __future__ import annotations

import argparse
import concurrent.futures
import csv
import json
import math
import statistics
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

EXP3 = Path(__file__).resolve().parent
EXPERIMENTS = EXP3.parent
sys.path.insert(0, str(EXPERIMENTS / "common"))

import build_env  # noqa: E402


def run_case(bin_path: Path, raw_dir: Path, spec: dict) -> dict:
    tag = spec["tag"]
    run_id = f"{tag}_n{spec['numNodes']}_r{spec['rngRun']}"
    out_csv = raw_dir / f"{run_id}.csv"
    log_path = raw_dir / f"{run_id}.log"
    if out_csv.exists() and out_csv.stat().st_size > 0:
        with out_csv.open() as f:
            rows = list(csv.DictReader(f))
        if len(rows) == 1:
            return rows[0]
    args = [
        str(bin_path),
        f"--numNodes={spec['numNodes']}",
        "--numFlows=10",
        f"--simTime={spec.get('simTime', 150)}",
        "--areaMax=750",
        "--MaxRange=250",
        f"--numGroups={spec['numGroups']}",
        f"--colludersPerGroup={spec['colludersPerGroup']}",
        f"--attack={'true' if spec['attack'] else 'false'}",
        f"--enableCrisp={'true' if spec['crisp'] else 'false'}",
        "--CrispAuthEnabled=true",
        f"--enableMobilityFilterAodv={'true' if spec['mda'] else 'false'}",
        "--dropRate=0.60",
        "--stealthAttack=false",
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
    return rows[0]


def aggregate(rows: list[dict]) -> list[dict]:
    grouped = defaultdict(list)
    for r in rows:
        grouped[(r["tag"], int(r["numNodes"]))].append(r)

    summary = []
    num_fields = [
        "pdrPercent", "avgDelayMs", "throughputKbps", "meanHopDelivered", "meanHopFlowMon",
        "attackDroppedPackets", "attackForgedReplies", "crispAuthFailures",
        "tp", "fp", "precision", "recall", "fpr", "isolationLatencyS", "routeFlaps",
        "ctrlTxCount", "ctrlTxBytes",
    ]
    for (tag, n), grp in sorted(grouped.items()):
        entry = {"tag": tag, "nodes": n, "runs": len(grp)}
        for k in num_fields:
            vals = [float(x[k]) for x in grp]
            for v in vals:
                if math.isnan(v) or math.isinf(v):
                    raise ValueError(f"Invalid float {v} in {(tag, n, k)}")
            if k == "isolationLatencyS":
                detected = [v for v in vals if v >= 0.0]
                entry[k] = round(statistics.mean(detected), 2) if detected else -1.0
            else:
                entry[k] = round(statistics.mean(vals), 2)
                if k in {"pdrPercent", "avgDelayMs", "meanHopDelivered", "recall", "precision", "fpr"}:
                    entry[f"{k}_sd"] = round(statistics.stdev(vals), 2) if len(vals) > 1 else 0.0
        summary.append(entry)
    return summary


def build_specs(seeds_40: list[int], seeds_60: list[int], sim_time: int) -> list[dict]:
    specs = []
    modes = [
        ("clean_aodv", dict(attack=False, crisp=False, mda=False)),
        ("clean_crisp", dict(attack=False, crisp=True, mda=False)),
        ("clean_mda", dict(attack=False, crisp=False, mda=True)),
        ("clean_crisp_mda", dict(attack=False, crisp=True, mda=True)),
        ("atk20_aodv", dict(attack=True, crisp=False, mda=False)),
        ("atk20_crisp", dict(attack=True, crisp=True, mda=False)),
        ("atk20_mda", dict(attack=True, crisp=False, mda=True)),
        ("atk20_crisp_mda", dict(attack=True, crisp=True, mda=True)),
    ]
    for tag, kw in modes:
        for r in seeds_40:
            specs.append({"tag": tag, "numNodes": 40, "numGroups": 2, "colludersPerGroup": 4, "rngRun": r, "simTime": sim_time, **kw})
        for r in seeds_60:
            specs.append({"tag": tag, "numNodes": 60, "numGroups": 3, "colludersPerGroup": 4, "rngRun": r, "simTime": sim_time, **kw})
    return specs


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()

    build_env.prepare_base(overlay_fn=None, force_rebuild_aodv=False)
    bin_path = EXPERIMENTS / "build" / "bin" / "antic_driver"
    if not bin_path.exists():
        bin_path = build_env.compile_binary(EXPERIMENTS / "common" / "driver.cc", "antic_driver")

    if args.smoke:
        raw_dir = EXP3 / "raw_smoke"
        raw_dir.mkdir(parents=True, exist_ok=True)
        t0 = time.time()
        smoke_specs = [
            {"tag": "smoke_clean_crisp", "numNodes": 40, "numGroups": 2, "colludersPerGroup": 4, "rngRun": 1, "simTime": 150, "attack": False, "crisp": True, "mda": False},
            {"tag": "smoke_atk20_crisp", "numNodes": 40, "numGroups": 2, "colludersPerGroup": 4, "rngRun": 1, "simTime": 150, "attack": True, "crisp": True, "mda": False},
        ]
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            rows = list(ex.map(lambda s: run_case(bin_path, raw_dir, s), smoke_specs))
        print(f"Elapsed: {time.time() - t0:.2f}s")
        print(json.dumps(rows, indent=2))
        return

    raw_dir = EXP3 / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    specs = build_specs(list(range(1, 11)), list(range(1, 11)), 150)
    rows = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(run_case, bin_path, raw_dir, s) for s in specs]
        for idx, fut in enumerate(concurrent.futures.as_completed(futs), 1):
            rows.append(fut.result())
            if idx % 20 == 0 or idx == len(specs):
                print(f"[EXP3] Completed {idx}/{len(specs)} runs", flush=True)

    rows.sort(key=lambda r: (r["tag"], int(r["numNodes"]), int(r["rngRun"])))
    all_csv = EXP3 / "exp3_all_runs.csv"
    with all_csv.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    summary = aggregate(rows)
    (EXP3 / "exp3_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    sum_csv = EXP3 / "exp3_summary.csv"
    with sum_csv.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summary[0].keys()))
        w.writeheader()
        w.writerows(summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
