#!/usr/bin/env python3
"""Build publication figures, compact tables, and paired tests for CRISP-AODV."""

from __future__ import annotations

import csv
import math
from collections import defaultdict
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
from matplotlib.ticker import FuncFormatter
from scipy.stats import rankdata, wilcoxon


ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "data" / "primary_480_matrix"
OUT = ROOT / "generated"
FIG = ROOT / "figures"

MODES = ["plain", "crisp", "mda_aodv", "crisp_mda"]
LABELS = {
    "plain": "AODV",
    "crisp": "CRISP-AODV",
    "mda_aodv": "MDA-AODV",
    "crisp_mda": "CRISP + MDA",
}
COLORS = {
    "plain": "#4D4D4D",
    "crisp": "#0072B2",
    "mda_aodv": "#E69F00",
    "crisp_mda": "#009E73",
}
MARKERS = {"plain": "o", "crisp": "s", "mda_aodv": "^", "crisp_mda": "D"}


def set_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 10,
            "axes.labelsize": 10.5,
            "axes.titlesize": 11,
            "legend.fontsize": 9.5,
            "xtick.labelsize": 9.5,
            "ytick.labelsize": 9.5,
            "axes.linewidth": 0.8,
            "grid.linewidth": 0.45,
            "lines.linewidth": 1.6,
            "lines.markersize": 4.8,
            "savefig.bbox": "tight",
            "savefig.pad_inches": 0.03,
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
        }
    )


def load_aggregates() -> dict[tuple[int, int, str], dict[str, str]]:
    data: dict[tuple[int, int, str], dict[str, str]] = {}
    for path in sorted(MATRIX.glob("nodes_*/attack_*/aggregate.csv")):
        nodes = int(path.parent.parent.name.removeprefix("nodes_"))
        attack = int(path.parent.name.removeprefix("attack_"))
        with path.open(newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                data[(nodes, attack, row["mode"])] = row
    expected = 3 * 4 * 4
    if len(data) != expected:
        raise RuntimeError(f"expected {expected} aggregate rows, found {len(data)}")
    return data


def load_per_seed() -> dict[tuple[int, int, str], dict[int, dict[str, str]]]:
    data: dict[tuple[int, int, str], dict[int, dict[str, str]]] = defaultdict(dict)
    path = MATRIX / "matrix_summary.csv"
    with path.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            key = (int(row["networkNodes"]), int(row["attackerPercent"]), row["mode"])
            data[key][int(row["seed"])] = row
    if sum(len(rows) for rows in data.values()) != 480:
        raise RuntimeError("matrix_summary.csv does not contain 480 per-seed rows")
    return data


def f(row: dict[str, str], key: str) -> float:
    raw = row.get(key, "")
    return float(raw) if raw not in {"", "N/A"} else math.nan


def save(fig: plt.Figure, stem: str) -> None:
    FIG.mkdir(parents=True, exist_ok=True)
    for suffix in ("pdf", "png"):
        fig.savefig(FIG / f"{stem}.{suffix}", dpi=300)
    plt.close(fig)


def metric_facets(
    data: dict[tuple[int, int, str], dict[str, str]],
    metric: str,
    ci: str,
    ylabel: str,
    stem: str,
    log_y: bool = False,
) -> None:
    nodes_list = [40, 60, 80]
    attacks = [0, 10, 20, 30]
    fig, axes = plt.subplots(1, 3, figsize=(7.15, 2.25), sharex=True, sharey=True)
    for ax, nodes in zip(axes, nodes_list):
        for mode in MODES:
            y = [f(data[(nodes, attack, mode)], metric) for attack in attacks]
            e = [f(data[(nodes, attack, mode)], ci) for attack in attacks]
            ax.errorbar(
                attacks,
                y,
                yerr=e,
                label=LABELS[mode],
                color=COLORS[mode],
                marker=MARKERS[mode],
                capsize=2.2,
            )
        ax.set_title(f"{nodes} UAVs")
        ax.set_xlabel("Blackhole nodes (%)")
        ax.set_xticks(attacks)
        ax.grid(True, alpha=0.35)
        if log_y:
            ax.set_yscale("log")
    axes[0].set_ylabel(ylabel)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=4, frameon=False, bbox_to_anchor=(0.5, 1.08))
    fig.subplots_adjust(top=0.79, bottom=0.22, left=0.08, right=0.995, wspace=0.12)
    save(fig, stem)


def detection_figure(data: dict[tuple[int, int, str], dict[str, str]]) -> None:
    nodes_list = [40, 60, 80]
    attacks = [10, 20, 30]
    fig, axes = plt.subplots(1, 3, figsize=(7.15, 2.2), sharex=True, sharey=True)
    for ax, nodes in zip(axes, nodes_list):
        for mode in ("crisp", "crisp_mda"):
            recall = [f(data[(nodes, attack, mode)], "detectionRecall%_mean") for attack in attacks]
            error = [f(data[(nodes, attack, mode)], "detectionRecall%_ci95") for attack in attacks]
            ax.errorbar(
                attacks,
                recall,
                yerr=error,
                color=COLORS[mode],
                marker=MARKERS[mode],
                label=LABELS[mode],
                capsize=2.2,
            )
        ax.set_title(f"{nodes} UAVs")
        ax.set_xlabel("Blackhole nodes (%)")
        ax.set_xticks(attacks)
        ax.grid(True, alpha=0.35)
    axes[0].set_ylabel("Node-level recall (%)")
    axes[0].set_ylim(45, 104)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=2, frameon=False, bbox_to_anchor=(0.5, 1.07))
    fig.subplots_adjust(top=0.8, bottom=0.22, left=0.08, right=0.995, wspace=0.12)
    save(fig, "scale_detection_recall")


def headline_ablation(data: dict[tuple[int, int, str], dict[str, str]]) -> None:
    nodes, attack = 40, 20
    x = np.arange(len(MODES))
    pdr = [f(data[(nodes, attack, mode)], "pdrPercent_mean") for mode in MODES]
    pdr_ci = [f(data[(nodes, attack, mode)], "pdrPercent_ci95") for mode in MODES]
    flaps = [f(data[(nodes, attack, mode)], "routeFlaps_mean") for mode in MODES]
    flaps_ci = [f(data[(nodes, attack, mode)], "routeFlaps_ci95") for mode in MODES]
    fig, axes = plt.subplots(1, 2, figsize=(7.15, 2.35))
    colors = [COLORS[m] for m in MODES]
    axes[0].bar(x, pdr, yerr=pdr_ci, color=colors, capsize=2.5, width=0.68)
    axes[0].set_ylabel("PDR (%)")
    axes[0].set_ylim(0, 100)
    axes[1].bar(x, flaps, yerr=flaps_ci, color=colors, capsize=2.5, width=0.68)
    axes[1].set_ylabel("RREP next-hop replacements")
    axes[1].set_yscale("log")
    for ax in axes:
        ax.set_xticks(x, ["AODV", "CRISP", "MDA", "CRISP+MDA"], rotation=18, ha="right")
        ax.grid(axis="y", alpha=0.3)
    axes[0].set_title("Delivery")
    axes[1].set_title("Route stability")
    fig.suptitle("40 UAVs, 20% strict blackholes", y=1.08, fontsize=11)
    fig.subplots_adjust(top=0.82, bottom=0.27, left=0.09, right=0.995, wspace=0.28)
    save(fig, "headline_ablation")


def overhead_figure() -> None:
    timing_path = ROOT / "data" / "primary_480_matrix" / "sha256_timing.txt"
    values: dict[str, float] = {}
    with timing_path.open(encoding="utf-8") as fh:
        for line in fh:
            if "," not in line:
                continue
            key, value = line.strip().split(",", 1)
            try:
                values[key] = float(value)
            except ValueError:
                pass
    labels = ["1 hash", "Gap 1", "Gap 10", "Anchor 100", "Anchor 10k", "Chain init"]
    ns = [
        values["single_hash_8B_ns"],
        values["continuity_gap_1_ns"],
        values["continuity_gap_10_ns"],
        values["anchor_100_steps_ns"],
        values["anchor_10000_steps_ns"],
        values["chain_init_10000_steps_ns"],
    ]
    fig, ax = plt.subplots(figsize=(3.5, 2.35))
    ax.bar(np.arange(len(ns)), ns, color="#0072B2", width=0.68)
    ax.set_yscale("log")
    ax.set_ylabel("Host benchmark time (ns, log scale)")
    ax.set_xticks(np.arange(len(ns)), labels, rotation=28, ha="right")
    ax.grid(axis="y", alpha=0.3)
    fig.subplots_adjust(bottom=0.34, left=0.2, right=0.99, top=0.98)
    save(fig, "ofa_host_timing")


def ofa_workflow() -> None:
    fig, ax = plt.subplots(figsize=(3.5, 1.85))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 6)
    ax.axis("off")
    box = dict(boxstyle="round,pad=0.35,rounding_size=0.08", fc="white", ec="#25304A", lw=1.1)
    decision = dict(boxstyle="round,pad=0.35,rounding_size=0.08", fc="#E8F1F7", ec="#0072B2", lw=1.2)
    reject = dict(boxstyle="round,pad=0.3,rounding_size=0.08", fc="#FBE9E7", ec="#B33A3A", lw=1.1)
    accept = dict(boxstyle="round,pad=0.3,rounding_size=0.08", fc="#E7F4ED", ec="#247A52", lw=1.1)
    ax.text(1.45, 4.7, "Destination\nprivate seed", ha="center", va="center", bbox=box)
    ax.text(4.95, 4.7, "Hash chain\nand public anchor", ha="center", va="center", bbox=box)
    ax.text(8.45, 4.7, "RREP carries\nepoch, seq., tag", ha="center", va="center", bbox=box)
    ax.text(5.0, 2.65, "Does the tag hash to the\ncached tag or public anchor?", ha="center", va="center", bbox=decision)
    ax.text(2.55, 0.75, "Accept freshness\nthen update route", ha="center", va="center", bbox=accept)
    ax.text(7.45, 0.75, "Reject before\nstate update", ha="center", va="center", bbox=reject)
    arrow = dict(arrowstyle="-|>", color="#202020", lw=1.2, mutation_scale=10)
    ax.annotate("", xy=(3.75, 4.7), xytext=(2.55, 4.7), arrowprops=arrow)
    ax.annotate("", xy=(7.2, 4.7), xytext=(6.1, 4.7), arrowprops=arrow)
    ax.annotate("", xy=(5.8, 3.25), xytext=(7.8, 4.05), arrowprops=arrow)
    ax.annotate("", xy=(4.25, 3.25), xytext=(4.65, 4.05), arrowprops=arrow)
    ax.annotate("", xy=(3.1, 1.35), xytext=(4.4, 2.05), arrowprops=arrow)
    ax.annotate("", xy=(6.9, 1.35), xytext=(5.6, 2.05), arrowprops=arrow)
    ax.text(3.65, 1.75, "yes", fontsize=9.5, color="#247A52")
    ax.text(6.32, 1.75, "no", fontsize=9.5, color="#B33A3A")
    fig.subplots_adjust(left=0.02, right=0.98, top=0.98, bottom=0.02)
    save(fig, "ofa_workflow")


def write_compact_table(data: dict[tuple[int, int, str], dict[str, str]]) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    fields = [
        "nodes",
        "attackPercent",
        "mode",
        "pdrMean",
        "pdrCI95",
        "delayMeanMs",
        "delayCI95",
        "routeFlapsMean",
        "routeFlapsCI95",
        "precisionMean",
        "recallMean",
        "accuracyMean",
        "falsePositiveRateMean",
        "isolationLatencyMeanS",
    ]
    with (OUT / "scale_results_compact.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for nodes in (40, 60, 80):
            for attack in (0, 10, 20, 30):
                for mode in MODES:
                    row = data[(nodes, attack, mode)]
                    writer.writerow(
                        {
                            "nodes": nodes,
                            "attackPercent": attack,
                            "mode": mode,
                            "pdrMean": row["pdrPercent_mean"],
                            "pdrCI95": row["pdrPercent_ci95"],
                            "delayMeanMs": row["avgDelayMs_mean"],
                            "delayCI95": row["avgDelayMs_ci95"],
                            "routeFlapsMean": row["routeFlaps_mean"],
                            "routeFlapsCI95": row["routeFlaps_ci95"],
                            "precisionMean": row.get("detectionPrecision%_mean", ""),
                            "recallMean": row.get("detectionRecall%_mean", ""),
                            "accuracyMean": row.get("detectionAccuracy%_mean", ""),
                            "falsePositiveRateMean": row.get("falsePositiveRate%_mean", ""),
                            "isolationLatencyMeanS": row.get("isolationLatencyS_mean", ""),
                        }
                    )


def rank_biserial(differences: np.ndarray) -> float:
    nonzero = differences[differences != 0]
    if len(nonzero) == 0:
        return 0.0
    ranks = rankdata(np.abs(nonzero))
    positive = float(ranks[nonzero > 0].sum())
    negative = float(ranks[nonzero < 0].sum())
    return (positive - negative) / (positive + negative)


def holm_adjust(p_values: list[float]) -> list[float]:
    order = np.argsort(p_values)
    adjusted = [1.0] * len(p_values)
    running = 0.0
    count = len(p_values)
    for rank, index in enumerate(order):
        value = min(1.0, (count - rank) * p_values[index])
        running = max(running, value)
        adjusted[index] = running
    return adjusted


def paired_tests(per_seed: dict[tuple[int, int, str], dict[int, dict[str, str]]]) -> None:
    comparisons = [("crisp", "plain"), ("mda_aodv", "plain"), ("crisp_mda", "crisp")]
    metrics = ["pdrPercent", "avgDelayMs", "routeFlaps"]
    rows: list[dict[str, object]] = []
    for metric in metrics:
        family: list[dict[str, object]] = []
        for nodes in (40, 60, 80):
            for attack in (10, 20, 30):
                for treatment, reference in comparisons:
                    seeds = sorted(set(per_seed[(nodes, attack, treatment)]) & set(per_seed[(nodes, attack, reference)]))
                    a = np.array([float(per_seed[(nodes, attack, treatment)][s][metric]) for s in seeds])
                    b = np.array([float(per_seed[(nodes, attack, reference)][s][metric]) for s in seeds])
                    delta = a - b
                    if np.allclose(delta, 0):
                        p_value = 1.0
                    else:
                        p_value = float(wilcoxon(delta, zero_method="wilcox", alternative="two-sided").pvalue)
                    family.append(
                        {
                            "metric": metric,
                            "nodes": nodes,
                            "attackPercent": attack,
                            "treatment": treatment,
                            "reference": reference,
                            "n": len(seeds),
                            "medianPairedDifference": float(np.median(delta)),
                            "rankBiserial": rank_biserial(delta),
                            "pRaw": p_value,
                        }
                    )
        adjusted = holm_adjust([float(row["pRaw"]) for row in family])
        for row, p_adj in zip(family, adjusted):
            row["pHolm"] = p_adj
            rows.append(row)
    with (OUT / "paired_tests.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    set_style()
    aggregate = load_aggregates()
    per_seed = load_per_seed()
    metric_facets(
        aggregate,
        "pdrPercent_mean",
        "pdrPercent_ci95",
        "Packet delivery ratio (%)",
        "scale_pdr",
    )
    metric_facets(
        aggregate,
        "avgDelayMs_mean",
        "avgDelayMs_ci95",
        "End-to-end delay (ms)",
        "scale_delay",
    )
    metric_facets(
        aggregate,
        "routeFlaps_mean",
        "routeFlaps_ci95",
        "RREP next-hop replacements (log scale)",
        "scale_route_flaps",
        log_y=True,
    )
    detection_figure(aggregate)
    headline_ablation(aggregate)
    overhead_figure()
    ofa_workflow()
    write_compact_table(aggregate)
    paired_tests(per_seed)
    print(f"Wrote figures to {FIG}")
    print(f"Wrote tables to {OUT}")


if __name__ == "__main__":
    main()
