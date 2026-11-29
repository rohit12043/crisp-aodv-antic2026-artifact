#!/usr/bin/env python3
"""Run Task 6: 80n comparison (AODV, CRISP fallback, Shoja 2011, SAODV ECDSA-P256), 5 seeds."""
from __future__ import annotations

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

OUT_DIR = Path(__file__).resolve().parent
EXPERIMENTS = OUT_DIR.parent.parent
sys.path.insert(0, str(EXPERIMENTS / "common"))
import build_env  # noqa: E402

BIN_PATH = EXPERIMENTS / "build" / "bin" / "antic_driver"


def run_case(spec: dict) -> dict:
    raw_dir = OUT_DIR / "task6_raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    run_id = f"{spec['tag']}_n80_r{spec['rngRun']}"
    out_csv = raw_dir / f"{run_id}.csv"
    log_path = raw_dir / f"{run_id}.log"
    if out_csv.exists() and out_csv.stat().st_size > 0:
        with out_csv.open() as f:
            rows = list(csv.DictReader(f))
        if len(rows) == 1:
            return rows[0]

    args = [
        str(BIN_PATH),
        "--numNodes=80",
        "--numFlows=10",
        "--simTime=150",
        "--areaMax=300",
        "--numGroups=4",
        "--colludersPerGroup=4",
        "--attack=true",
        f"--enableCrisp={'true' if spec['crisp'] else 'false'}",
        f"--CrispAuthEnabled={'true' if spec['crisp'] else 'false'}",
        f"--intermediateFallback={'true' if spec['crisp'] else 'false'}",
        f"--baselineMode={spec['baselineMode']}",
        "--enableMobilityFilterAodv=false",
        "--dropRate=0.60",
        "--stealthAttack=false",
        f"--rngRun={spec['rngRun']}",
        f"--tag={spec['tag']}",
        f"--outCsv={out_csv}",
    ]
    t0 = time.perf_counter()
    res = subprocess.run(args, capture_output=True, text=True, env=build_env.run_env())
    wall = time.perf_counter() - t0
    log_path.write_text(res.stdout + f"\nWALL_S={wall:.2f}\n--- STDERR ---\n" + res.stderr)
    if res.returncode != 0 or not out_csv.exists():
        raise RuntimeError(f"Case {run_id} failed ({res.returncode}):\n{res.stderr[:500]}")
    with out_csv.open() as f:
        rows = list(csv.DictReader(f))
    if len(rows) != 1:
        raise RuntimeError(f"Expected 1 CSV row for {run_id}, got {len(rows)}")
    return rows[0]


def main() -> None:
    specs = []
    modes = [
        ("t6_aodv", dict(crisp=False, baselineMode="none")),
        ("t6_crisp_fallback", dict(crisp=True, baselineMode="none")),
        ("t6_shoja2011", dict(crisp=False, baselineMode="shoja")),
        ("t6_saodv_ecdsa", dict(crisp=False, baselineMode="saodv")),
    ]
    for tag, kw in modes:
        for r in range(1, 6):
            specs.append({"tag": tag, "rngRun": r, **kw})

    rows = []
    t_start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(run_case, s) for s in specs]
        for idx, fut in enumerate(concurrent.futures.as_completed(futs), 1):
            rows.append(fut.result())
            print(f"[TASK6_80N] Completed {idx}/{len(specs)} ({time.perf_counter()-t_start:.1f}s)", flush=True)

    rows.sort(key=lambda r: (r["tag"], int(r["rngRun"])))
    with (OUT_DIR / "task6_all_runs.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    grouped = defaultdict(list)
    for r in rows:
        grouped[(r["tag"], r["baselineMode"])].append(r)

    fields = [
        "pdrPercent", "avgDelayMs", "ctrlTxBytes", "attackDroppedPackets",
        "crispAuthFailures", "cryptoSignCount", "cryptoVerifyCount", "cryptoHashOps", "cryptoCpuMs",
        "recall", "precision", "fpr",
    ]
    summary = []
    for (tag, bmode), grp in sorted(grouped.items()):
        entry = {"tag": tag, "baselineMode": bmode, "nodes": 80, "runs": len(grp)}
        for k in fields:
            vals = [float(x[k]) for x in grp]
            if any(math.isnan(v) or math.isinf(v) for v in vals):
                raise ValueError(f"Invalid float in {(tag, k)}")
            entry[k] = round(statistics.mean(vals), 2)
            if k in ("pdrPercent", "ctrlTxBytes"):
                entry[f"{k}_sd"] = round(statistics.stdev(vals), 2)
        summary.append(entry)

    (OUT_DIR / "task6_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
