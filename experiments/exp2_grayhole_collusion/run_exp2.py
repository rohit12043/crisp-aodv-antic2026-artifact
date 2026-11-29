#!/usr/bin/env python3
"""Experiment 2: Grayhole / Selective Dropping (2A) and Colluding Attacks (2B)."""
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

EXP2 = Path(__file__).resolve().parent
EXPERIMENTS = EXP2.parent
sys.path.insert(0, str(EXPERIMENTS / "common"))

import aodv_overlay  # noqa: E402
import build_env  # noqa: E402


def build_all() -> Path:
    build_env.prepare_base(overlay_fn=None, force_rebuild_aodv=False)
    return build_env.compile_binary(EXPERIMENTS / "common" / "driver.cc", "antic_driver")


def run_case(bin_path: Path, raw_dir: Path, spec: dict) -> dict:
    tag = spec["tag"]
    run_id = f"{tag}_n{spec['numNodes']}_r{spec['rngRun']}"
    out_csv = raw_dir / f"{run_id}.csv"
    log_path = raw_dir / f"{run_id}.log"
    if out_csv.exists() and out_csv.stat().st_size > 0:
        with out_csv.open() as f:
            rows = list(csv.DictReader(f))
        if len(rows) == 1:
            row = rows[0]
            row["suite"] = spec["suite"]
            return row
    args = [
        str(bin_path),
        f"--numNodes={spec['numNodes']}",
        f"--numFlows=10",
        f"--simTime={spec.get('simTime', 150)}",
        f"--areaMax=300",
        f"--numGroups={spec['numGroups']}",
        f"--colludersPerGroup={spec['colludersPerGroup']}",
        f"--attack=true",
        f"--enableCrisp={'true' if spec['crisp'] else 'false'}",
        f"--CrispAuthEnabled={'true' if spec.get('crispAuth', True) else 'false'}",
        f"--enableMobilityFilterAodv=false",
        f"--dropRate={spec.get('dropRate', 1.0)}",
        f"--stealthAttack={'true' if spec.get('stealthAttack', False) else 'false'}",
        f"--stealthDropRate={spec.get('stealthDropRate', 0.5)}",
        f"--stealthForgeRate={spec.get('stealthForgeRate', 0.5)}",
        f"--honestWindowSec={spec.get('honestWindowSec', 10)}",
        f"--honestCycleSec={spec.get('honestCycleSec', 20)}",
        f"--forgeRrep={'true' if spec.get('forgeRrep', True) else 'false'}",
        f"--useValidTagReplay={'true' if spec.get('useValidTagReplay', False) else 'false'}",
        f"--colludeTagShare={'true' if spec.get('colludeTagShare', False) else 'false'}",
        f"--colludeQuorumAlign={'true' if spec.get('colludeQuorumAlign', False) else 'false'}",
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
    row = rows[0]
    row["suite"] = spec["suite"]
    return row


def aggregate(rows: list[dict]) -> list[dict]:
    grouped = defaultdict(list)
    for r in rows:
        grouped[(r["suite"], r["tag"], int(r["numNodes"]))].append(r)

    summary = []
    num_fields = [
        "pdrPercent", "avgDelayMs", "throughputKbps", "meanHopDelivered", "meanHopFlowMon",
        "attackDroppedPackets", "attackForgedReplies", "crispAuthFailures",
        "tp", "fp", "precision", "recall", "fpr", "isolationLatencyS", "routeFlaps",
        "ctrlTxCount", "ctrlTxBytes",
    ]
    for (suite, tag, n), grp in sorted(grouped.items()):
        entry = {"suite": suite, "tag": tag, "nodes": n, "runs": len(grp)}
        for k in num_fields:
            vals = [float(x[k]) for x in grp]
            for v in vals:
                if math.isnan(v) or math.isinf(v):
                    raise ValueError(f"Invalid float {v} in {(suite, tag, n, k)}")
            if k == "isolationLatencyS":
                detected = [v for v in vals if v >= 0.0]
                entry[k] = round(statistics.mean(detected), 2) if detected else -1.0
            else:
                entry[k] = round(statistics.mean(vals), 2)
                if k in {"pdrPercent", "recall", "precision", "fpr"}:
                    entry[f"{k}_sd"] = round(statistics.stdev(vals), 2) if len(vals) > 1 else 0.0
        summary.append(entry)
    return summary


def build_specs(seeds_40: list[int], seeds_60: list[int], sim_time: int) -> list[dict]:
    specs = []

    # Grayhole and selective-dropping variants (40 UAVs, 20% attackers).
    scenarios_2a = [
        ("2a_blackhole100_aodv", dict(crisp=False, dropRate=1.0, stealthAttack=False, forgeRrep=True)),
        ("2a_blackhole100_crisp", dict(crisp=True, dropRate=1.0, stealthAttack=False, forgeRrep=True)),
        ("2a_grayhole50_aodv", dict(crisp=False, dropRate=0.5, stealthAttack=False, forgeRrep=True)),
        ("2a_grayhole50_crisp", dict(crisp=True, dropRate=0.5, stealthAttack=False, forgeRrep=True)),
        ("2a_stealth50_aodv", dict(crisp=False, dropRate=0.5, stealthAttack=True, stealthDropRate=0.5, stealthForgeRate=0.5, forgeRrep=True)),
        ("2a_stealth50_crisp", dict(crisp=True, dropRate=0.5, stealthAttack=True, stealthDropRate=0.5, stealthForgeRate=0.5, forgeRrep=True)),
        ("2a_pure_dp_gray50_aodv", dict(crisp=False, dropRate=0.5, stealthAttack=False, forgeRrep=False)),
        ("2a_pure_dp_gray50_crisp", dict(crisp=True, dropRate=0.5, stealthAttack=False, forgeRrep=False)),
    ]
    for tag, kw in scenarios_2a:
        for r in seeds_40:
            specs.append({"suite": "2A", "tag": tag, "numNodes": 40, "numGroups": 2, "colludersPerGroup": 4, "rngRun": r, "simTime": sim_time, **kw})
    # 60-UAV scaling checks (5 seeds).
    n60_2a_tags = {"2a_grayhole50_aodv", "2a_grayhole50_crisp", "2a_stealth50_crisp", "2a_pure_dp_gray50_crisp"}
    for tag, kw in scenarios_2a:
        if tag in n60_2a_tags:
            for r in seeds_60:
                specs.append({"suite": "2A", "tag": tag, "numNodes": 60, "numGroups": 3, "colludersPerGroup": 4, "rngRun": r, "simTime": sim_time, **kw})

    # Colluding cliques: quorum alignment without OFA and tag-sharing replay with OFA.
    scenarios_2b = [
        ("2b_indep_noofa", dict(crisp=True, crispAuth=False, dropRate=1.0, forgeRrep=True, useValidTagReplay=False, colludeTagShare=False, colludeQuorumAlign=False)),
        ("2b_collude_align_noofa", dict(crisp=True, crispAuth=False, dropRate=1.0, forgeRrep=True, useValidTagReplay=False, colludeTagShare=False, colludeQuorumAlign=True)),
        ("2b_indep_replay_full", dict(crisp=True, crispAuth=True, dropRate=1.0, forgeRrep=True, useValidTagReplay=True, colludeTagShare=False, colludeQuorumAlign=False)),
        ("2b_collude_share_replay_full", dict(crisp=True, crispAuth=True, dropRate=1.0, forgeRrep=True, useValidTagReplay=True, colludeTagShare=True, colludeQuorumAlign=False)),
        ("2b_collude_share_replay_aodv", dict(crisp=False, crispAuth=False, dropRate=1.0, forgeRrep=True, useValidTagReplay=True, colludeTagShare=True, colludeQuorumAlign=False)),
    ]
    for tag, kw in scenarios_2b:
        for r in seeds_40:
            specs.append({"suite": "2B", "tag": tag, "numNodes": 40, "numGroups": 2, "colludersPerGroup": 4, "rngRun": r, "simTime": sim_time, **kw})
    n60_2b_tags = {"2b_collude_share_replay_full", "2b_collude_share_replay_aodv"}
    for tag, kw in scenarios_2b:
        if tag in n60_2b_tags:
            for r in seeds_60:
                specs.append({"suite": "2B", "tag": tag, "numNodes": 60, "numGroups": 3, "colludersPerGroup": 4, "rngRun": r, "simTime": sim_time, **kw})
    return specs


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--smoke", action="store_true", help="Compile and run 1 fast 35s sanity check per key mode")
    parser.add_argument("--workers", type=int, default=10)
    args = parser.parse_args()

    bin_path = build_all()
    if args.smoke:
        raw_dir = EXP2 / "raw_smoke"
        raw_dir.mkdir(parents=True, exist_ok=True)
        smoke_specs = [
            {"suite": "2A", "tag": "smoke_gray50", "numNodes": 40, "numGroups": 2, "colludersPerGroup": 4, "rngRun": 1, "simTime": 45, "crisp": True, "dropRate": 0.5, "forgeRrep": True},
            {"suite": "2A", "tag": "smoke_puredp", "numNodes": 40, "numGroups": 2, "colludersPerGroup": 4, "rngRun": 1, "simTime": 45, "crisp": True, "dropRate": 0.5, "forgeRrep": False},
            {"suite": "2B", "tag": "smoke_collude_share", "numNodes": 40, "numGroups": 2, "colludersPerGroup": 4, "rngRun": 1, "simTime": 45, "crisp": True, "crispAuth": True, "dropRate": 1.0, "useValidTagReplay": True, "colludeTagShare": True},
        ]
        rows = [run_case(bin_path, raw_dir, s) for s in smoke_specs]
        print(json.dumps(rows, indent=2))
        return

    raw_dir = EXP2 / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    specs = build_specs(list(range(1, 11)), list(range(1, 6)), 150)
    rows = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(run_case, bin_path, raw_dir, s) for s in specs]
        for idx, fut in enumerate(concurrent.futures.as_completed(futs), 1):
            rows.append(fut.result())
            if idx % 20 == 0 or idx == len(specs):
                print(f"[EXP2] Completed {idx}/{len(specs)} runs", flush=True)

    rows.sort(key=lambda r: (r["suite"], r["tag"], int(r["numNodes"]), int(r["rngRun"])))
    all_csv = EXP2 / "exp2_all_runs.csv"
    with all_csv.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    summary = aggregate(rows)
    (EXP2 / "exp2_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    sum_csv = EXP2 / "exp2_summary.csv"
    with sum_csv.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summary[0].keys()))
        w.writeheader()
        w.writerows(summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
