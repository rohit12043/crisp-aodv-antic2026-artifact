#!/usr/bin/env python3
"""Run Tasks 1, 3, and 5 cleanly inside experiments/results/antic_final/."""
from __future__ import annotations

import concurrent.futures
import csv
import json
import math
import re
import statistics
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent
EXPERIMENTS = OUT_DIR.parent.parent
sys.path.insert(0, str(EXPERIMENTS / "common"))
import build_env  # noqa: E402

BIN_PATH = EXPERIMENTS / "build" / "bin" / "antic_driver"


def run_one(spec: dict) -> dict:
    raw_dir = OUT_DIR / spec["subdir"]
    raw_dir.mkdir(parents=True, exist_ok=True)
    run_id = f"{spec['tag']}_r{spec['rngRun']}"
    out_csv = raw_dir / f"{run_id}.csv"
    log_path = raw_dir / f"{run_id}.log"

    if out_csv.exists() and out_csv.stat().st_size > 0 and log_path.exists():
        with out_csv.open() as f:
            rows = list(csv.DictReader(f))
        if len(rows) == 1:
            rows[0]["task"] = spec["task"]
            rows[0]["label"] = spec["label"]
            return rows[0]

    args = [
        str(BIN_PATH),
        "--numNodes=40",
        "--numFlows=10",
        "--simTime=150",
        "--areaMax=300",
        "--numGroups=2",
        "--colludersPerGroup=4",
        "--attack=true",
        "--enableCrisp=true",
        f"--CrispAuthEnabled={'true' if spec.get('crispAuth', True) else 'false'}",
        "--intermediateFallback=true",
        f"--stage1Enabled={'true' if spec.get('s1', True) else 'false'}",
        f"--stage2Enabled={'true' if spec.get('s2', True) else 'false'}",
        f"--stage3Enabled={'true' if spec.get('s3', True) else 'false'}",
        "--enableMobilityFilterAodv=false",
        "--dropRate=0.60",
        "--stealthAttack=false",
        f"--SeqNoHardThreshold={spec.get('hard', 5000)}",
        f"--TokenBucketRate={spec.get('tbrate', 10.0)}",
        f"--TokenBucketBurst={spec.get('tbburst', 20.0)}",
        f"--ns3::aodv::RoutingProtocol::SeqJumpSoftThreshold={spec.get('soft', 100)}",
        f"--ns3::aodv::RoutingProtocol::CrispChainLen={spec.get('chainLen', 10000)}",
        f"--rngRun={spec['rngRun']}",
        f"--tag={spec['tag']}",
        f"--outCsv={out_csv}",
    ]
    env = build_env.run_env()
    if spec.get("nslog"):
        env["NS_LOG"] = spec["nslog"]

    res = subprocess.run(args, capture_output=True, text=True, env=env)
    log_path.write_text(res.stdout + "\n--- STDERR ---\n" + res.stderr)
    if res.returncode != 0 or not out_csv.exists():
        raise RuntimeError(f"Failed {run_id} (rc={res.returncode}):\n{res.stderr[:500]}")
    with out_csv.open() as f:
        rows = list(csv.DictReader(f))
    if len(rows) != 1:
        raise RuntimeError(f"Expected 1 row in {out_csv}, got {len(rows)}")
    rows[0]["task"] = spec["task"]
    rows[0]["label"] = spec["label"]
    return rows[0]


def analyze_rekey_logs(raw_dir: Path, tag: str, seeds: list[int]) -> dict:
    rekey_epochs = []
    boot_rekeys = []
    ofa_total = []
    ofa_zero_ep = []
    ofa_ep_gt0_win5s = []
    ofa_ep_gt1_win5s = []
    for r in seeds:
        txt = (raw_dir / f"{tag}_r{r}.log").read_text()
        boot_cnt = 0
        roll_cnt = 0
        rekey_events = []
        for line in txt.splitlines():
            m = re.match(r"\+(\d+\.\d+)s \[node \d+\] CRISP-REKEY self=(\S+) epoch=(\d+)", line)
            if m:
                t, ip, ep = float(m.group(1)), m.group(2), int(m.group(3))
                if ep == 1:
                    boot_cnt += 1
                else:
                    roll_cnt += 1
                    rekey_events.append((t, ip, ep))
        tot = 0
        z = 0
        w_gt0 = 0
        w_gt1 = 0
        for line in txt.splitlines():
            m = re.match(r"\+(\d+\.\d+)s \[node \d+\] CRISP-OFA: hash-chain auth failure from (\S+) dst (\S+) seq (\d+) epoch (\d+)", line)
            if m:
                t, dst, ep = float(m.group(1)), m.group(3), int(m.group(5))
                tot += 1
                if ep == 0:
                    z += 1
                else:
                    # Match transition failures within 5.0 s after destination rekey.
                    if any(rt <= t <= rt + 5.0 and rip == dst for rt, rip, _ in rekey_events):
                        w_gt0 += 1
                        if ep >= 2:
                            w_gt1 += 1
        boot_rekeys.append(boot_cnt)
        rekey_epochs.append(roll_cnt)
        ofa_total.append(tot)
        ofa_zero_ep.append(z)
        ofa_ep_gt0_win5s.append(w_gt0)
        ofa_ep_gt1_win5s.append(w_gt1)

    return {
        "boot_rekeys_mean": round(statistics.mean(boot_rekeys), 2),
        "epoch_rollovers_mean": round(statistics.mean(rekey_epochs), 2),
        "epoch_rollovers_per_seed": rekey_epochs,
        "ofa_failures_total_mean": round(statistics.mean(ofa_total), 2),
        "ofa_epoch0_mean": round(statistics.mean(ofa_zero_ep), 2),
        "ofa_nonzero_epoch_within_5s_of_dst_rekey_mean": round(statistics.mean(ofa_ep_gt0_win5s), 2),
        "ofa_nonzero_epoch_within_5s_per_seed": ofa_ep_gt0_win5s,
        "ofa_new_epoch_within_5s_mean": round(statistics.mean(ofa_ep_gt1_win5s), 2),
    }


def main() -> None:
    seeds = list(range(1, 11))
    specs = []

    # Parameter sensitivity sweeps (Full CRISP with fallback, 40 UAVs, 20% attackers).
    t1_defs = [
        ("t1_hard_2500", "Theta_hard=2500", dict(hard=2500)),
        ("t1_hard_10000", "Theta_hard=10000", dict(hard=10000)),
        ("t1_soft_50", "Theta_soft=50", dict(soft=50)),
        ("t1_soft_200", "Theta_soft=200", dict(soft=200)),
        ("t1_tbrate_5", "TokenBucketRate=5", dict(tbrate=5.0)),
        ("t1_tbrate_20", "TokenBucketRate=20", dict(tbrate=20.0)),
        ("t1_tbburst_10", "TokenBucketBurst=10", dict(tbburst=10.0)),
        ("t1_tbburst_40", "TokenBucketBurst=40", dict(tbburst=40.0)),
    ]
    for tag, label, kw in t1_defs:
        for r in seeds:
            specs.append({"task": "task1", "subdir": "task1_raw", "tag": tag, "label": label, "rngRun": r, **kw})

    # Complementary Stage 1 and OFA/Stage 3 ablations.
    t3_defs = [
        ("t3_ofa_on_no_s1", "OFA+S2+S3 (No S1)", dict(crispAuth=True, s1=False, s2=True, s3=True)),
        ("t3_ofa_off_no_s3", "S1+S2 (No OFA/S3)", dict(crispAuth=False, s1=True, s2=True, s3=False)),
    ]
    for tag, label, kw in t3_defs:
        for r in seeds:
            specs.append({"task": "task3", "subdir": "task3_raw", "tag": tag, "label": label, "rngRun": r, **kw})

    # Epoch rollover evaluation (CrispChainLen=200 vs. 10,000).
    for r in seeds:
        specs.append({
            "task": "task5", "subdir": "task5_raw", "tag": "t5_chain200", "label": "ChainLen=200",
            "rngRun": r, "chainLen": 200, "nslog": "AodvRoutingProtocol=level_warn|prefix_time",
        })
        specs.append({
            "task": "task5", "subdir": "task5_raw", "tag": "t5_chain10000", "label": "ChainLen=10000",
            "rngRun": r, "chainLen": 10000,
        })

    rows = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        futs = [ex.submit(run_one, s) for s in specs]
        for idx, fut in enumerate(concurrent.futures.as_completed(futs), 1):
            rows.append(fut.result())
            if idx % 20 == 0 or idx == len(specs):
                print(f"[TASKS_1_3_5] {idx}/{len(specs)} done", flush=True)

    rows.sort(key=lambda r: (r["task"], r["tag"], int(r["rngRun"])))
    with (OUT_DIR / "tasks_1_3_5_all_runs.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    grouped = defaultdict(list)
    for r in rows:
        grouped[(r["task"], r["tag"], r["label"])].append(r)

    summary = []
    for (task, tag, label), grp in sorted(grouped.items()):
        entry = {"task": task, "tag": tag, "label": label, "runs": len(grp)}
        for k in ("pdrPercent", "recall", "precision", "fpr", "attackDroppedPackets", "crispAuthFailures", "ctrlTxCount"):
            vals = [float(x[k]) for x in grp]
            if any(math.isnan(v) or math.isinf(v) for v in vals):
                raise ValueError(f"NaN/Inf in {(tag, k)}")
            entry[k] = round(statistics.mean(vals), 2)
            if k in ("pdrPercent", "recall", "precision", "fpr"):
                entry[f"{k}_sd"] = round(statistics.stdev(vals), 2)
        summary.append(entry)

    rekey_stats = analyze_rekey_logs(OUT_DIR / "task5_raw", "t5_chain200", seeds)
    out_obj = {"summary": summary, "task5_rekey_audit": rekey_stats}
    (OUT_DIR / "tasks_1_3_5_summary.json").write_text(json.dumps(out_obj, indent=2) + "\n")
    print(json.dumps(out_obj, indent=2))


if __name__ == "__main__":
    main()
