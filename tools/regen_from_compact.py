#!/usr/bin/env python3
"""Regenerate scale_pdr.pdf/png and headline_ablation.pdf/png from the
included generated/scale_results_compact.csv, using the same style and
layout as build_paper_assets.py (now with larger fonts for legibility).

This is a standalone adapter for environments that don't have the raw
experiment_results/final_scale_attack_matrix tree available -- it reads
the already-aggregated compact CSV shipped in generated/ instead.
"""
from __future__ import annotations

import csv
import math
from pathlib import Path

import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
COMPACT = ROOT / "generated" / "scale_results_compact.csv"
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
            "font.size": 10.5,
            "axes.labelsize": 11,
            "axes.titlesize": 11.5,
            "legend.fontsize": 10.5,
            "xtick.labelsize": 10,
            "ytick.labelsize": 10,
            "axes.linewidth": 0.9,
            "grid.linewidth": 0.5,
            "lines.linewidth": 1.8,
            "lines.markersize": 5.5,
            "savefig.bbox": "tight",
            "savefig.pad_inches": 0.05,
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
        }
    )


def load_compact() -> dict[tuple[int, int, str], dict[str, float]]:
    data: dict[tuple[int, int, str], dict[str, float]] = {}
    with COMPACT.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            key = (int(row["nodes"]), int(row["attackPercent"]), row["mode"])
            data[key] = {
                "pdrPercent_mean": float(row["pdrMean"]),
                "pdrPercent_ci95": float(row["pdrCI95"]),
                "avgDelayMs_mean": float(row["delayMeanMs"]),
                "avgDelayMs_ci95": float(row["delayCI95"]),
                "routeFlaps_mean": float(row["routeFlapsMean"]),
                "routeFlaps_ci95": float(row["routeFlapsCI95"]),
            }
    return data


def f(row: dict[str, float], key: str) -> float:
    return row.get(key, math.nan)


def save(fig: plt.Figure, stem: str) -> None:
    FIG.mkdir(parents=True, exist_ok=True)
    for suffix in ("pdf", "png"):
        fig.savefig(FIG / f"{stem}.{suffix}", dpi=300)
    plt.close(fig)


def metric_facets(data, metric, ci, ylabel, stem, log_y=False) -> None:
    nodes_list = [40, 60, 80]
    attacks = [0, 10, 20, 30]
    fig, axes = plt.subplots(1, 3, figsize=(7.6, 2.55), sharex=True, sharey=True)
    for ax, nodes in zip(axes, nodes_list):
        for mode in MODES:
            y = [f(data[(nodes, attack, mode)], metric) for attack in attacks]
            e = [f(data[(nodes, attack, mode)], ci) for attack in attacks]
            ax.errorbar(
                attacks, y, yerr=e, label=LABELS[mode], color=COLORS[mode],
                marker=MARKERS[mode], capsize=2.8,
            )
        ax.set_title(f"{nodes} UAVs", pad=6)
        ax.set_xlabel("Blackhole nodes (%)")
        ax.set_xticks(attacks)
        ax.grid(True, alpha=0.35)
        if log_y:
            ax.set_yscale("log")
    axes[0].set_ylabel(ylabel)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(
        handles, labels, loc="upper center", ncol=4, frameon=True,
        facecolor="white", edgecolor="#D0D0D0", bbox_to_anchor=(0.52, 1.04),
        columnspacing=1.2, handletextpad=0.5,
    )
    fig.subplots_adjust(top=0.75, bottom=0.20, left=0.09, right=0.99, wspace=0.14)
    save(fig, stem)


def headline_ablation(data) -> None:
    import numpy as np

    nodes, attack = 40, 20
    x = np.arange(len(MODES))
    pdr = [f(data[(nodes, attack, mode)], "pdrPercent_mean") for mode in MODES]
    pdr_ci = [f(data[(nodes, attack, mode)], "pdrPercent_ci95") for mode in MODES]
    flaps = [f(data[(nodes, attack, mode)], "routeFlaps_mean") for mode in MODES]
    flaps_ci = [f(data[(nodes, attack, mode)], "routeFlaps_ci95") for mode in MODES]
    fig, axes = plt.subplots(1, 2, figsize=(7.4, 2.65))
    colors = [COLORS[m] for m in MODES]
    b0 = axes[0].bar(x, pdr, yerr=pdr_ci, color=colors, capsize=3.0, width=0.62)
    axes[0].set_ylabel("PDR (%)")
    axes[0].set_ylim(0, 108)
    for rect, val in zip(b0, pdr):
        axes[0].text(rect.get_x() + rect.get_width() / 2.0, val + 6.5, f"{val:.1f}%",
                     ha="center", va="bottom", fontsize=8.5, fontweight="bold")
    b1 = axes[1].bar(x, flaps, yerr=flaps_ci, color=colors, capsize=3.0, width=0.62)
    axes[1].set_ylabel("RREP next-hop replacements")
    axes[1].set_yscale("log")
    axes[1].set_ylim(300, 22000)
    for rect, val in zip(b1, flaps):
        axes[1].text(rect.get_x() + rect.get_width() / 2.0, val * 1.28, f"{int(round(val))}",
                     ha="center", va="bottom", fontsize=8.5, fontweight="bold")
    for ax in axes:
        ax.set_xticks(x, ["AODV", "CRISP", "MDA", "CRISP+MDA"], rotation=12, ha="right")
        ax.grid(axis="y", alpha=0.3)
    axes[0].set_title("Delivery (higher is better)")
    axes[1].set_title("Route stability (lower is better)")
    fig.suptitle("40 UAVs, 20% strict blackholes", y=1.01, fontsize=11.5, fontweight="bold")
    fig.subplots_adjust(top=0.81, bottom=0.22, left=0.09, right=0.99, wspace=0.28)
    save(fig, "headline_ablation")


def main() -> None:
    set_style()
    data = load_compact()
    metric_facets(data, "pdrPercent_mean", "pdrPercent_ci95", "Packet delivery ratio (%)", "scale_pdr")
    metric_facets(data, "avgDelayMs_mean", "avgDelayMs_ci95", "End-to-end delay (ms)", "scale_delay")
    metric_facets(
        data, "routeFlaps_mean", "routeFlaps_ci95",
        "RREP next-hop replacements (log scale)", "scale_route_flaps", log_y=True,
    )
    headline_ablation(data)
    print(f"Wrote figures to {FIG}")


if __name__ == "__main__":
    main()
