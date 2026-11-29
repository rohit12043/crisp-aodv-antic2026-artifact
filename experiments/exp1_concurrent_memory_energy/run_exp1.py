#!/usr/bin/env python3
"""Compile and execute Experiment 1 (Concurrent RREP burst, sizeof/heap, analytical energy)."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

EXP1 = Path(__file__).resolve().parent
EXPERIMENTS = EXP1.parent
sys.path.insert(0, str(EXPERIMENTS / "common"))

import build_env  # noqa: E402


def exp1_overlay(src_aodv: Path) -> None:
    hdr = src_aodv / "model" / "aodv-routing-protocol.h"
    text = hdr.read_text()
    anchor = "    friend struct CrispSoftDisconnectTest;"
    if anchor not in text:
        raise RuntimeError("Missing friend anchor in aodv-routing-protocol.h")
    text = text.replace(anchor, anchor + "\n    friend struct CrispAnticExp1Bench;", 1)
    hdr.write_text(text)


def main() -> None:
    build_env.prepare_base(overlay_fn=exp1_overlay, force_rebuild_aodv=False)
    bin_path = build_env.compile_binary(EXP1 / "exp1_benchmark.cc", "exp1_benchmark")
    csv_out = EXP1 / "exp1_concurrent_results.csv"
    log_out = EXP1 / "exp1_benchmark.log"
    res = subprocess.run(
        [str(bin_path), f"--outCsv={csv_out}"],
        capture_output=True,
        text=True,
        env=build_env.run_env(),
    )
    log_out.write_text(res.stdout + "\n--- STDERR ---\n" + res.stderr)
    if res.returncode != 0:
        raise RuntimeError(f"exp1_benchmark failed ({res.returncode}):\n{res.stderr}")
    print(res.stdout)


if __name__ == "__main__":
    main()
