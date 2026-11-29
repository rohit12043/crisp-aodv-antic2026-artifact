#!/usr/bin/env python3
"""Analytical radio & MCU energy model for Experiment 1.

Separates measured simulation/hardware inputs from analytical energy equations:
- Radio power: IEEE 802.11b transceiver model (Feeney & Nilsson, INFOCOM 2001:
  P_tx = 1.40 W, P_rx = 0.97 W at 1 Mbps nominal; 1 bit = 1 us at 1 Mbps).
- MCU active compute power: Espressif ESP8266EX Datasheet (80 MHz, 3.3 V,
  80 mA typ. active CPU = 264 mW), combined with measured ESP8266 hash-loop
  durations from esp8266_summary.json.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path
from collections import defaultdict
import statistics

ROOT = Path(__file__).resolve().parents[2]
EXP1 = Path(__file__).resolve().parent
RESULTS_210 = ROOT / "data" / "supplementary_210_campaign" / "results.csv"
ESP_JSON = ROOT / "data" / "esp8266" / "summary.json"

# Analytical hardware constants (explicitly cited in paper)
BITRATE_BPS = 1_000_000.0  # 802.11b DsssRate1Mbps
P_TX_W = 1.40              # Feeney & Nilsson (INFOCOM 2001) nominal 802.11b TX power (W)
P_RX_W = 0.97              # Feeney & Nilsson (INFOCOM 2001) nominal 802.11b RX power (W)
P_MCU_W = 0.264            # ESP8266EX Datasheet: 3.3 V * 80 mA active CPU @ 80 MHz


def main() -> None:
    esp = json.loads(ESP_JSON.read_text())["measurements"]

    # Per-packet airtime overhead at 1 Mbps nominal rate.
    e_tx_10b_uj = P_TX_W * (10 * 8 / BITRATE_BPS) * 1e6
    e_rx_10b_uj = P_RX_W * (10 * 8 / BITRATE_BPS) * 1e6
    # 32 B HELLO extension corresponds to 61 B OFA+MDA HELLO vs. 29 B baseline.
    e_tx_32b_uj = P_TX_W * (32 * 8 / BITRATE_BPS) * 1e6
    e_rx_32b_uj = P_RX_W * (32 * 8 / BITRATE_BPS) * 1e6

    t_1_us = float(esp["continuity_gap_1"]["mean_us"])
    t_100_us = float(esp["continuity_gap_100"]["mean_us"])
    t_10k_us = float(esp["anchor_fallback_10000"]["mean_us"])
    e_mcu_1_uj = P_MCU_W * t_1_us
    e_mcu_100_uj = P_MCU_W * t_100_us
    e_mcu_10k_uj = P_MCU_W * t_10k_us

    # 150 s control-plane TX energy aggregated from 210-run campaign CSV.
    rows = list(csv.DictReader(RESULTS_210.open()))
    grouped = defaultdict(list)
    for r in rows:
        grouped[(int(r["nodes"]), r["mode"])].append(r)

    mission = []
    for (n, mode), lst in sorted(grouped.items()):
        if mode not in {"modified_aodv", "full", "ofa_only", "tbmr"}:
            continue
        ctrl_tx = statistics.mean(float(x["control_tx"]) for x in lst)
        ctrl_bytes = statistics.mean(float(x["aodv_payload_bytes"]) for x in lst)
        rep_bytes = statistics.mean(float(x["trust_report_payload_bytes"]) for x in lst)
        tot_bytes = ctrl_bytes + rep_bytes
        # Add assumed 48 B UDP/IP/MAC header per control transmission to payload bytes.
        tot_wire_bytes = tot_bytes + ctrl_tx * 48.0
        e_tx_total_j = P_TX_W * (tot_wire_bytes * 8.0 / BITRATE_BPS)
        e_tx_per_node_mj = (e_tx_total_j / n) * 1000.0
        mission.append({
            "nodes": n,
            "mode": mode,
            "mean_control_tx": round(ctrl_tx, 1),
            "mean_payload_bytes": round(tot_bytes, 1),
            "est_fleet_ctrl_tx_energy_j": round(e_tx_total_j, 3),
            "est_per_node_ctrl_tx_energy_mj": round(e_tx_per_node_mj, 2),
        })

    out = {
        "constants": {
            "bitrate_bps": BITRATE_BPS,
            "p_tx_w": P_TX_W,
            "p_rx_w": P_RX_W,
            "p_mcu_w": P_MCU_W,
            "radio_ref": "Feeney & Nilsson, IEEE INFOCOM 2001 (802.11b 1 Mbps nominal)",
            "mcu_ref": "Espressif ESP8266EX Datasheet (80 MHz, 3.3 V, 80 mA active CPU)",
        },
        "per_op_energy_uJ": {
            "rrep_10B_tx_uJ": round(e_tx_10b_uj, 2),
            "rrep_10B_rx_uJ": round(e_rx_10b_uj, 2),
            "hello_32B_tx_uJ": round(e_tx_32b_uj, 2),
            "hello_32B_rx_uJ": round(e_rx_32b_uj, 2),
            "mcu_1_hash_uJ": round(e_mcu_1_uj, 2),
            "mcu_100_hashes_mJ": round(e_mcu_100_uj / 1000.0, 3),
            "mcu_10000_hashes_mJ": round(e_mcu_10k_uj / 1000.0, 2),
        },
        "mission_150s_20pct_attack": mission,
    }
    (EXP1 / "energy_analysis.json").write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
