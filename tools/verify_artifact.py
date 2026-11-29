#!/usr/bin/env python3
"""Verify that derived CSVs and JSON summaries match raw data inside this artifact."""
from __future__ import annotations

import csv
import hashlib
import json
import shutil
import statistics
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_primary_480() -> None:
    compact = ROOT / "generated" / "scale_results_compact.csv"
    paired = ROOT / "generated" / "paired_tests.csv"
    before_compact = sha256(compact)
    before_paired = sha256(paired)
    subprocess.run([sys.executable, str(ROOT / "tools" / "build_paper_assets.py")], check=True)
    if (ROOT / "figures").exists():
        shutil.rmtree(ROOT / "figures")
    assert sha256(compact) == before_compact, "scale_results_compact.csv drifted"
    assert sha256(paired) == before_paired, "paired_tests.csv drifted"
    print("[OK] 480-run primary matrix -> generated/scale_results_compact.csv & paired_tests.csv")


def verify_supplementary_210() -> None:
    case_files = sorted((ROOT / "data" / "supplementary_210_campaign" / "cases").glob("n*_r*/record.json"))
    assert len(case_files) == 210, f"Expected 210 record.json files, found {len(case_files)}"
    records = [json.loads(p.read_text(encoding="utf-8")) for p in case_files]
    by_cell = defaultdict(list)
    for r in records:
        by_cell[(r["nodes"], r["mode"])].append(r)

    pnc = json.loads((ROOT / "generated" / "per_node_coverage_summary.json").read_text(encoding="utf-8"))
    assert len(pnc) == 21
    for entry in pnc:
        key = (entry["nodes"], entry["mode"])
        lst = by_cell[key]
        assert len(lst) == 10
        total_atk = sum(len(x["measurements"]["attackers"]) for x in lst)
        ever_conf = sum(
            1 for x in lst for a in x["measurements"]["attackers"] if a["first_confirmation_s"] >= 0
        )
        total_fp = sum(x["measurements"]["honest_observer_union_fp"] for x in lst)
        honest_sum = sum(x["nodes"] - len(x["measurements"]["attackers"]) for x in lst)
        recall = round(100.0 * ever_conf / total_atk, 2)
        fpr = round(100.0 * total_fp / honest_sum, 3)
        covs, ttds, post_ttds = [], [], []
        pre_drops = 0
        tot_drops = 0
        for x in lst:
            hn = x["nodes"] - len(x["measurements"]["attackers"])
            for a in x["measurements"]["attackers"]:
                covs.append(100.0 * a["final_honest_observers"] / hn)
                pre_drops += a["pre_confirmation_attack_drops"]
                tot_drops += a["total_attack_drops"]
                if a["first_confirmation_s"] >= 0:
                    ttds.append(a["first_confirmation_s"])
                    if a["first_attack_s"] >= 0:
                        post_ttds.append(a["first_confirmation_s"] - a["first_attack_s"])
        assert abs(recall - entry["union_recall_pct"]) < 0.02, key
        assert abs(round(statistics.mean(covs), 2) - entry["mean_honest_coverage_pct"]) < 0.02, key
        assert total_fp == entry["union_fp"], key
        assert abs(fpr - entry["union_fpr_pct"]) < 0.002, key
        assert pre_drops == entry["pre_conf_drops"], key
        assert tot_drops == entry["total_attack_drops"], key
        if entry["ttd_median_s"] is not None:
            assert abs(round(statistics.median(ttds), 2) - entry["ttd_median_s"]) < 0.02, key
        if entry["post_attack_median_s"] is not None:
            assert abs(round(statistics.median(post_ttds), 2) - entry["post_attack_median_s"]) < 0.02, key

    obs = json.loads((ROOT / "generated" / "observer_distribution_summary.json").read_text(encoding="utf-8"))
    for n_str, entry in obs.items():
        lst = by_cell[(int(n_str), "full")]
        covs = [
            100.0 * a["final_honest_observers"] / (x["nodes"] - len(x["measurements"]["attackers"]))
            for x in lst
            for a in x["measurements"]["attackers"]
        ]
        assert round(statistics.median(covs), 2) == entry["coverage_pct_median"]
    print("[OK] 210-run supplementary campaign -> per_node_coverage_summary.json & observer_distribution_summary.json")


def verify_esp_and_energy() -> None:
    esp_sum = ROOT / "data" / "esp8266" / "summary.json"
    before_esp = sha256(esp_sum)
    subprocess.run([sys.executable, str(ROOT / "data" / "esp8266" / "verify_capture.py")], check=True, stdout=subprocess.DEVNULL)
    assert sha256(esp_sum) == before_esp, "esp8266 summary.json drifted"

    eng_json = ROOT / "experiments" / "exp1_concurrent_memory_energy" / "energy_analysis.json"
    before_eng = sha256(eng_json)
    subprocess.run(
        [sys.executable, str(ROOT / "experiments" / "exp1_concurrent_memory_energy" / "analyze_energy.py")],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    assert sha256(eng_json) == before_eng, "energy_analysis.json drifted"
    print("[OK] ESP8266 capture parser & Exp1 analytical energy scripts reproduced outputs byte-for-byte")


def verify_exp_csv_means() -> None:
    def check_mean(csv_path: Path, filter_fn, col: str, expected: float, tol: float = 0.02) -> None:
        with csv_path.open(encoding="utf-8") as fh:
            vals = [float(r[col]) for r in csv.DictReader(fh) if filter_fn(r)]
        actual = statistics.mean(vals)
        assert abs(actual - expected) <= tol, f"{csv_path.name} {col}: expected {expected}, got {actual}"

    check_mean(ROOT / "experiments/exp5_baselines_shoja_saodv/exp5_all_runs.csv", lambda r: r["numNodes"] == "40" and r["tag"] == "exp5_crisp_fallback", "pdrPercent", 78.35)
    check_mean(ROOT / "experiments/exp5_baselines_shoja_saodv/exp5_all_runs.csv", lambda r: r["numNodes"] == "60" and r["tag"] == "exp5_crisp_fallback", "pdrPercent", 53.14)
    check_mean(ROOT / "experiments/results/antic_final/task6_all_runs.csv", lambda r: r["tag"] == "t6_saodv_ecdsa", "pdrPercent", 15.22)
    check_mean(ROOT / "experiments/results/antic_final/task6_all_runs.csv", lambda r: r["tag"] == "t6_shoja2011", "pdrPercent", 28.67)
    check_mean(ROOT / "experiments/exp3_multihop_area/exp3_fallback_audit_per_seed.csv", lambda r: r["numNodes"] == "40" and r["tag"] == "clean_crisp_patched", "fpr", 6.75)
    check_mean(ROOT / "experiments/exp3_multihop_area/exp3_fallback_audit_per_seed.csv", lambda r: r["numNodes"] == "60" and r["tag"] == "atk20_crisp_patched", "pdrPercent", 72.47)
    check_mean(ROOT / "experiments/results/antic_final/tasks_1_3_5_all_runs.csv", lambda r: r["label"] == "OFA+S2+S3 (No S1)", "pdrPercent", 78.35)
    check_mean(ROOT / "experiments/results/antic_final/tasks_1_3_5_all_runs.csv", lambda r: r["label"] == "ChainLen=200", "pdrPercent", 78.09)
    print("[OK] Exp3, Exp5, and antic_final raw CSV aggregates match reported table values")


def main() -> None:
    verify_primary_480()
    verify_supplementary_210()
    verify_esp_and_energy()
    verify_exp_csv_means()
    print("ALL ARTIFACT CHECKS PASSED")


if __name__ == "__main__":
    main()
