#!/usr/bin/env python3
"""Audit intermediate AuthTag=0 RREPs (750x750 unpatched vs patched fallback, plus 300x300 check)."""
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

EXP3 = Path(__file__).resolve().parent
EXPERIMENTS = EXP3.parent
sys.path.insert(0, str(EXPERIMENTS / "common"))

import aodv_overlay  # noqa: E402
import build_env  # noqa: E402


def build_all() -> Path:
    build_env.prepare_base(overlay_fn=aodv_overlay.apply_overlay, force_rebuild_aodv=True)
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
            rows[0]["group"] = spec["group"]
            return rows[0]
    args = [
        str(bin_path),
        f"--numNodes={spec['numNodes']}",
        "--numFlows=10",
        "--simTime=150",
        f"--areaMax={spec['areaMax']}",
        "--MaxRange=250",
        f"--numGroups={spec['numGroups']}",
        f"--colludersPerGroup={spec['colludersPerGroup']}",
        f"--attack={'true' if spec['attack'] else 'false'}",
        "--enableCrisp=true",
        "--CrispAuthEnabled=true",
        f"--intermediateFallback={'true' if spec['fallback'] else 'false'}",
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
    rows[0]["group"] = spec["group"]
    return rows[0]


def aggregate(rows: list[dict]) -> list[dict]:
    grouped = defaultdict(list)
    for r in rows:
        grouped[(r["group"], r["tag"], int(r["numNodes"]), int(r["areaMax"]), int(r["intermediateFallback"]))].append(r)
    fields = [
        "pdrPercent", "avgDelayMs", "meanHopDelivered", "crispAuthFailures",
        "intermZeroTagCount", "tp", "fp", "precision", "recall", "fpr",
        "isolationLatencyS", "routeFlaps", "ctrlTxCount", "ctrlTxBytes",
    ]
    out = []
    for (grp_name, tag, n, area, fb), grp in sorted(grouped.items()):
        entry = {"group": grp_name, "tag": tag, "nodes": n, "areaMax": area, "intermediateFallback": fb, "runs": len(grp)}
        for k in fields:
            vals = [float(x[k]) for x in grp]
            if any(math.isnan(v) or math.isinf(v) for v in vals):
                raise ValueError(f"Invalid float in {(tag, n, k)}")
            if k == "isolationLatencyS":
                det = [v for v in vals if v >= 0.0]
                entry[k] = round(statistics.mean(det), 2) if det else -1.0
            else:
                entry[k] = round(statistics.mean(vals), 2)
                if k in {"pdrPercent", "precision", "recall", "fpr", "intermZeroTagCount"}:
                    entry[f"{k}_sd"] = round(statistics.stdev(vals), 2) if len(vals) > 1 else 0.0
        out.append(entry)
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()

    bin_path = build_all()
    if args.smoke:
        raw_dir = EXP3 / "raw_fallback_smoke"
        raw_dir.mkdir(parents=True, exist_ok=True)
        specs = [
            {"group": "750m_unpatched", "tag": "clean_crisp", "areaMax": 750, "numNodes": 40, "numGroups": 2, "colludersPerGroup": 4, "attack": False, "mda": False, "fallback": False, "rngRun": 1},
            {"group": "750m_patched", "tag": "clean_crisp_patched", "areaMax": 750, "numNodes": 40, "numGroups": 2, "colludersPerGroup": 4, "attack": False, "mda": False, "fallback": True, "rngRun": 1},
            {"group": "300m_audit", "tag": "clean_crisp_300m", "areaMax": 300, "numNodes": 40, "numGroups": 2, "colludersPerGroup": 4, "attack": False, "mda": False, "fallback": False, "rngRun": 1},
        ]
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            rows = list(ex.map(lambda s: run_case(bin_path, raw_dir, s), specs))
        print(json.dumps(rows, indent=2))
        return

    specs = []
    modes = [
        ("clean_crisp", dict(attack=False, mda=False)),
        ("clean_crisp_mda", dict(attack=False, mda=True)),
        ("atk20_crisp", dict(attack=True, mda=False)),
        ("atk20_crisp_mda", dict(attack=True, mda=True)),
    ]
    for base_tag, kw in modes:
        for n, g in [(40, 2), (60, 3)]:
            for r in range(1, 11):
                specs.append({"group": "750m_patched", "raw": "raw_patched", "tag": f"{base_tag}_patched", "areaMax": 750, "numNodes": n, "numGroups": g, "colludersPerGroup": 4, "fallback": True, "rngRun": r, **kw})
                specs.append({"group": "750m_unpatched_audit", "raw": "raw_unpatched_audit", "tag": f"{base_tag}_unpatched", "areaMax": 750, "numNodes": n, "numGroups": g, "colludersPerGroup": 4, "fallback": False, "rngRun": r, **kw})

    # 300x300 m fallback comparison audit (40 UAVs, 10 seeds).
    for base_tag, atk in [("clean_crisp_300m", False), ("atk20_crisp_300m", True)]:
        for r in range(1, 11):
            specs.append({"group": "300m_audit", "raw": "raw_300m_audit", "tag": base_tag, "areaMax": 300, "numNodes": 40, "numGroups": 2, "colludersPerGroup": 4, "attack": atk, "mda": False, "fallback": False, "rngRun": r})

    rows = []
    for s in specs:
        (EXP3 / s["raw"]).mkdir(parents=True, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(run_case, bin_path, EXP3 / s["raw"], s) for s in specs]
        for idx, fut in enumerate(concurrent.futures.as_completed(futs), 1):
            rows.append(fut.result())
            if idx % 20 == 0 or idx == len(specs):
                print(f"[EXP3-AUDIT] Completed {idx}/{len(specs)} runs", flush=True)

    rows.sort(key=lambda r: (r["group"], r["tag"], int(r["numNodes"]), int(r["rngRun"])))
    with (EXP3 / "exp3_fallback_audit_per_seed.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    summary = aggregate(rows)
    (EXP3 / "exp3_fallback_audit_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    with (EXP3 / "exp3_fallback_audit_summary.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summary[0].keys()))
        w.writeheader()
        w.writerows(summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
