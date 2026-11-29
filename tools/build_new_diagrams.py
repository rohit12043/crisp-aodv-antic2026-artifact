#!/usr/bin/env python3
"""Generate the two new architecture diagrams for CRISP-AODV Section IV.

Matches the visual style already used for ofa_workflow.pdf/png in
build_paper_assets.py: white rounded boxes with a dark navy border, a light
blue decision box, and green/red accept/reject boxes, DejaVu Sans font.
"""
from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt

FIG = Path(__file__).resolve().parents[1] / "figures"

BOX = dict(boxstyle="round,pad=0.32,rounding_size=0.08", fc="white", ec="#25304A", lw=1.1)
STAGE = dict(boxstyle="round,pad=0.32,rounding_size=0.08", fc="#E8F1F7", ec="#0072B2", lw=1.2)
MOBILITY = dict(boxstyle="round,pad=0.32,rounding_size=0.08", fc="#FFF3E0", ec="#E69F00", lw=1.2)
REJECT = dict(boxstyle="round,pad=0.28,rounding_size=0.08", fc="#FBE9E7", ec="#B33A3A", lw=1.1)
ACCEPT = dict(boxstyle="round,pad=0.28,rounding_size=0.08", fc="#E7F4ED", ec="#247A52", lw=1.1)
ARROW = dict(arrowstyle="-|>", color="#202020", lw=1.2, mutation_scale=9)


def set_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 9.5,
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
        }
    )


def save(fig: plt.Figure, stem: str) -> None:
    FIG.mkdir(parents=True, exist_ok=True)
    for suffix in ("pdf", "png"):
        fig.savefig(FIG / f"{stem}.{suffix}", dpi=300)
    plt.close(fig)


def crisp_pipeline() -> None:
    """System-level pipeline: RREP -> OFA -> Stage 1/2/3 -> route install,
    with the optional MDA mobility filter shown as an independent module.
    Box centers below are not evenly-spaced guesses: the five top-row
    labels render at very different widths (e.g. "OFA hash-chain
    verification (Sec. IV-A)" vs "Stage 1: structural checks (Sec.
    IV-C)"), so evenly-spaced centers made Stage 2 and Stage 3 overlap.
    These centers were chosen so every box has a real measured gap to
    its neighbor at this font size/figure size; if the labels or
    figsize change, re-measure with get_window_extent() before reusing
    them."""
    fig, ax = plt.subplots(figsize=(8.6, 2.467))
    ax.set_xlim(0, 22)
    ax.set_ylim(0, 5.7)
    ax.axis("off")

    TOP_Y = 4.6
    ax.text(1.51, TOP_Y, "RREP\nreceived", ha="center", va="center", bbox=BOX)
    ax.text(5.08, TOP_Y, "OFA hash-chain\nverification (Sec. 4.1)", ha="center", va="center", bbox=STAGE)
    ax.text(9.58, TOP_Y, "Stage 1: structural\nchecks (Sec. 4.3)", ha="center", va="center", bbox=STAGE)
    ax.text(14.02, TOP_Y, "Stage 2: windowed\nreputation (Sec. 4.3)", ha="center", va="center", bbox=STAGE)
    ax.text(19.10, TOP_Y, "Stage 3: corroboration\nand baseline (Sec. 4.3)", ha="center", va="center", bbox=STAGE)
    ax.text(20.4, 2.5, "Route\ninstalled", ha="center", va="center", bbox=ACCEPT)
    ax.text(5.08, 1.75, "Reject before\nstate update", ha="center", va="center", bbox=REJECT)
    ax.text(11.6, 0.6, "Optional MDA-style mobility filter (Sec. 4.4): independent RREQ/RREP\n"
                          "forwarding preference; does not alter OFA, reputation, or epoch state.",
            ha="center", va="center", bbox=MOBILITY, fontsize=8.8)

    def arrow(x0, y0, x1, y1):
        ax.annotate("", xy=(x1, y1), xytext=(x0, y0), arrowprops=ARROW)

    arrow(2.5, TOP_Y, 2.838, TOP_Y)
    arrow(7.322, TOP_Y, 7.664, TOP_Y)
    arrow(11.496, TOP_Y, 11.838, TOP_Y)
    arrow(16.202, TOP_Y, 16.534, TOP_Y)

    arrow(5.08, 4.149, 5.08, 2.222)
    ax.text(4.35, 3.15, "fail", fontsize=8.6, color="#B33A3A")

    arrow(20.3, 4.147, 20.4, 2.967)
    ax.text(20.55, 3.6, "pass", fontsize=8.6, color="#247A52")

    # Stage 1 -> optional MDA filter: dashed to distinguish it from the
    # mandatory pipeline, but anchored to Stage 1's own bottom edge (not
    # floating in empty space) so it reads as "branches after Stage 1",
    # matching the section order (Sec. IV-C then IV-F) in the caption.
    ax.annotate("", xy=(10.3, 1.073), xytext=(9.7, 4.119),
                arrowprops=dict(arrowstyle="-|>", color="#8A6B00", lw=1.0,
                                 linestyle=(0, (3, 2)), mutation_scale=8))

    fig.subplots_adjust(left=0.01, right=0.99, top=0.98, bottom=0.02)
    save(fig, "crisp_pipeline")


def epoch_lifecycle() -> None:
    """Hash-chain epoch lifecycle: seed -> chain -> anchor -> tag
    consumption -> renewal, looping back to a fresh epoch.
    The "Consume tags ..." label is long enough that at 2 lines its box
    ran off the left edge of the axes and got clipped; it is wrapped to
    3 lines here so it fits with margin on both sides. The renewal
    loop-back arrow used to run from (10.6, 8.35) to (10.6, 1.75)
    without actually touching either box; a plain arc3 curve between
    the box edges cuts back through the middle of the column, so the
    loop is now an explicit elbow (out from "Chain exhausted", up
    beside the column, into "Destination samples") that visibly starts
    and ends on the two boxes it connects and never crosses the others.
    """
    fig, ax = plt.subplots(figsize=(3.0, 3.35))
    ax.set_xlim(0, 12.4)
    ax.set_ylim(0, 9.0)
    ax.axis("off")

    cx = 4.2
    ax.text(cx, 8.35, "Destination samples\nprivate seed x(d,e)", ha="center", va="center", bbox=BOX)
    ax.text(cx, 6.75, "Build chain h0 ... hN\nN = 10,000 (64-bit SHA-256)", ha="center", va="center", bbox=BOX)
    ax.text(cx, 5.15, "Publish anchor hN\nfor (d, e) in registry", ha="center", va="center", bbox=BOX)
    ax.text(cx, 3.55, "Consume tags h(N-s)\nwalking back per RREP\ns = 0..N-1", ha="center", va="center", bbox=STAGE)
    ax.text(cx, 1.6, "Chain exhausted,\nor early renewal\ntriggered", ha="center", va="center", bbox=REJECT, fontsize=8.8)

    def arrow(x0, y0, x1, y1, **kw):
        a = dict(ARROW)
        a.update(kw)
        ax.annotate("", xy=(x1, y1), xytext=(x0, y0), arrowprops=a)

    arrow(cx, 7.829, cx, 7.301)
    arrow(cx, 6.229, cx, 5.701)
    arrow(cx, 4.629, cx, 4.303)
    arrow(cx, 2.827, cx, 2.33)

    loop_x = 9.5
    ax.plot([6.747, loop_x], [1.6, 1.6], color="#202020", lw=1.1, solid_capstyle="round")
    ax.plot([loop_x, loop_x], [1.6, 8.35], color="#202020", lw=1.1, solid_capstyle="round")
    arrow(loop_x, 8.35, 7.473, 8.35)

    ax.text(10.9, 5.0, "epoch\ne+1:\nfresh\nseed,\nnew\nchain,\nnew\nanchor", ha="center", va="center",
            fontsize=6.4, color="#4D4D4D")
    ax.text(cx, 0.35, "Only this destination's epoch\nstate resets on renewal.",
            ha="center", va="center", fontsize=6.6, color="#4D4D4D")

    fig.subplots_adjust(left=0.02, right=0.98, top=0.99, bottom=0.02)
    save(fig, "epoch_lifecycle")


def main() -> None:
    set_style()
    crisp_pipeline()
    epoch_lifecycle()


if __name__ == "__main__":
    main()
