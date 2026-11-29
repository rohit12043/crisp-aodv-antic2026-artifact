#!/usr/bin/env python3
"""Experiment 5: Faithful Shoja et al. (2011) and Single-Signature SAODV (ECDSA-P256) baselines."""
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

EXP5 = Path(__file__).resolve().parent
EXPERIMENTS = EXP5.parent
sys.path.insert(0, str(EXPERIMENTS / "common"))

import aodv_overlay  # noqa: E402
import build_env  # noqa: E402


def build_all() -> Path:
    build_env.prepare_base(overlay_fn=None, force_rebuild_aodv=False)
    return build_env.compile_binary(EXPERIMENTS / "common" / "driver.cc", "antic_driver")


def run_crypto_microbench() -> dict[str, float]:
    bench_bin = EXPERIMENTS / "build" / "bin" / "bench_crypto"
    cmd = ["g++", "-std=c++20", "-O2", str(EXP5 / "bench_crypto.cc"), "-lcrypto", "-o", str(bench_bin)]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"bench_crypto build failed:\n{res.stderr}")
    run_res = subprocess.run([str(bench_bin)], capture_output=True, text=True)
    if run_res.returncode != 0:
        raise RuntimeError(f"bench_crypto run failed:\n{run_res.stderr}")
    out = {}
    for line in run_res.stdout.strip().splitlines():
        k, v = line.split("=", 1)
        out[k] = float(v)
    (EXP5 / "crypto_microbench.json").write_text(json.dumps(out, indent=2) + "\n")
    return out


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
        "--areaMax=300",
        f"--numGroups={spec['numGroups']}",
        f"--colludersPerGroup={spec['colludersPerGroup']}",
        "--attack=true",
        f"--enableCrisp={'true' if spec['crisp'] else 'false'}",
        f"--CrispAuthEnabled={'true' if spec['crisp'] else 'false'}",
        f"--intermediateFallback={'true' if spec['crisp'] else 'false'}",
        f"--baselineMode={spec['baselineMode']}",
        "--enableMobilityFilterAodv=false",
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
        grouped[(r["tag"], r["baselineMode"], int(r["numNodes"]))].append(r)

    fields = [
        "pdrPercent", "avgDelayMs", "throughputKbps", "meanHopDelivered",
        "attackDroppedPackets", "attackForgedReplies", "crispAuthFailures",
        "tp", "fp", "precision", "recall", "fpr", "isolationLatencyS", "routeFlaps",
        "ctrlTxCount", "ctrlTxBytes", "cryptoSignCount", "cryptoVerifyCount", "cryptoHashOps", "cryptoCpuMs",
    ]
    out = []
    for (tag, bmode, n), grp in sorted(grouped.items()):
        entry = {"tag": tag, "baselineMode": bmode, "nodes": n, "runs": len(grp)}
        for k in fields:
            vals = [float(x[k]) for x in grp]
            if any(math.isnan(v) or math.isinf(v) for v in vals):
                raise ValueError(f"Invalid float in {(tag, n, k)}")
            if k == "isolationLatencyS":
                det = [v for v in vals if v >= 0.0]
                entry[k] = round(statistics.mean(det), 2) if detected_len(det) else -1.0
            else:
                entry[k] = round(statistics.mean(vals), 2)
                if k in {"pdrPercent", "precision", "recall", "fpr", "ctrlTxBytes"}:
                    entry[f"{k}_sd"] = round(statistics.stdev(vals), 2) if len(vals) > 1 else 0.0
        out.append(entry)
    return out


def detected_len(det: list[float]) -> int:
    return len(det)


def build_specs(seeds_40: list[int], seeds_60: list[int]) -> list[dict]:
    specs = []
    modes = [
        ("exp5_aodv", dict(crisp=False, baselineMode="none")),
        ("exp5_crisp_fallback", dict(crisp=True, baselineMode="none")),
        ("exp5_shoja2011", dict(crisp=False, baselineMode="shoja")),
        ("exp5_saodv_ecdsa", dict(crisp=False, baselineMode="saodv")),
    ]
    for tag, kw in modes:
        for r in seeds_40:
            specs.append({"tag": tag, "numNodes": 40, "numGroups": 2, "colludersPerGroup": 4, "rngRun": r, **kw})
        for r in seeds_60:
            specs.append({"tag": tag, "numNodes": 60, "numGroups": 3, "colludersPerGroup": 4, "rngRun": r, **kw})
    return specs


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()

    micro = run_crypto_microbench()
    print("[EXP5] Crypto microbench:", json.dumps(micro, indent=2))
    bin_path = build_all()

    if args.smoke:
        raw_dir = EXP5 / "raw_smoke"
        raw_dir.mkdir(parents=True, exist_ok=True)
        smoke_specs = [
            {"tag": "smoke_aodv", "numNodes": 40, "numGroups": 2, "colludersPerGroup": 4, "rngRun": 1, "simTime": 60, "crisp": False, "baselineMode": "none"},
            {"tag": "smoke_crisp_fb", "numNodes": 40, "numGroups": 2, "colludersPerGroup": 4, "rngRun": 1, "simTime": 60, "crisp": True, "baselineMode": "none"},
            {"tag": "smoke_shoja", "numNodes": 40, "numGroups": 2, "colludersPerGroup": 4, "rngRun": 1, "simTime": 60, "crisp": False, "baselineMode": "shoja"},
            {"tag": "smoke_saodv", "numNodes": 40, "numGroups": 2, "colludersPerGroup": 4, "rngRun": 1, "simTime": 60, "crisp": False, "baselineMode": "saodv"},
        ]
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            rows = list(ex.map(lambda s: run_case(bin_path, raw_dir, s), smoke_specs))
        print(json.dumps(rows, indent=2))
        return

    raw_dir = EXP5 / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    specs = build_specs(list(range(1, 11)), list(range(1, 6)))
    rows = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(run_case, bin_path, raw_dir, s) for s in specs]
        for idx, fut in enumerate(concurrent.futures.as_completed(futs), 1):
            rows.append(fut.result())
            if idx % 10 == 0 or idx == len(specs):
                print(f"[EXP5] Completed {idx}/{len(specs)} runs", flush=True)

    rows.sort(key=lambda r: (r["tag"], int(r["numNodes"]), int(r["rngRun"])))
    with (EXP5 / "exp5_all_runs.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    summary = aggregate(rows)
    (EXP5 / "exp5_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    with (EXP5 / "exp5_summary.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summary[0].keys()))
        w.writeheader()
        w.writerows(summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
