#!/usr/bin/env python3
"""Isolated ns-3 experiment builder for ANTIC 2026 Phase 2.

Copies src/aodv/ into paper/antic2026/experiments/build/source/aodv/ and links
against the frozen optimized ns-3 libraries in
a prebuilt ns-3 optimized library tree without modifying upstream src/.
"""
from __future__ import annotations

import os
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
EXPERIMENTS = Path(__file__).resolve().parents[1]
FROZEN_BUILD = ROOT / "paper" / "tests" / "reviewer_v2" / "submission_complete" / "build"
BUILD = EXPERIMENTS / "build"

NS3_MODULES = (
    "applications",
    "flow-monitor",
    "wifi",
    "internet",
    "mobility",
    "network",
    "core",
)


def prepare_base(overlay_fn=None, force_rebuild_aodv: bool = False) -> Path:
    """Prepare isolated headers, shared libs, and compile libantic-aodv.so."""
    BUILD.mkdir(parents=True, exist_ok=True)
    src_aodv = BUILD / "source" / "aodv"
    lib_dir = BUILD / "lib"
    inc_dir = BUILD / "include"
    ns3_inc = inc_dir / "ns3"
    bin_dir = BUILD / "bin"
    lib_dir.mkdir(parents=True, exist_ok=True)
    ns3_inc.mkdir(parents=True, exist_ok=True)
    bin_dir.mkdir(parents=True, exist_ok=True)

    for path in (FROZEN_BUILD / "lib").glob("*.so*"):
        if path.name.startswith("libreviewer-aodv"):
            continue
        dst = lib_dir / path.name
        if not dst.exists():
            shutil.copy2(path.resolve(), dst)

    frozen_inc = FROZEN_BUILD / "include" / "ns3"
    for path in frozen_inc.iterdir():
        if path.is_file():
            dst = ns3_inc / path.name
            if not dst.exists():
                shutil.copy2(path.resolve(), dst)

    aodv_so = lib_dir / "libantic-aodv.so"
    if force_rebuild_aodv or not aodv_so.exists() or overlay_fn is not None:
        if src_aodv.exists():
            shutil.rmtree(src_aodv)
        shutil.copytree(ROOT / "src" / "aodv", src_aodv)
        if overlay_fn is not None:
            overlay_fn(src_aodv)
        for h in src_aodv.rglob("*.h"):
            dst = ns3_inc / h.name
            if dst.exists() or dst.is_symlink():
                dst.unlink()
            shutil.copy2(h, dst)

        sources = sorted((src_aodv / "model").glob("*.cc")) + sorted((src_aodv / "helper").glob("*.cc"))
        libs = [f"-L{lib_dir}"] + [f"-lns3-dev-{m}-optimized" for m in NS3_MODULES] + ["-lcrypto"]
        cmd = [
            "g++", "-std=c++20", "-O2", "-shared", "-fPIC",
            "-DNS3_LOG_ENABLE", "-DNS3_ASSERT_ENABLE",
            f"-I{inc_dir}",
            *map(str, sources),
            *libs,
            "-Wl,--disable-new-dtags",
            "-Wl,-rpath,$ORIGIN",
            "-o", str(aodv_so),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"libantic-aodv.so build failed:\n{res.stdout}\n{res.stderr}")
    return BUILD


def compile_binary(source_cc: Path, out_name: str, extra_includes: list[Path] | None = None) -> Path:
    """Compile a standalone experiment C++ file against libantic-aodv.so."""
    lib_dir = BUILD / "lib"
    inc_dir = BUILD / "include"
    bin_path = BUILD / "bin" / out_name
    libs = [f"-L{lib_dir}", "-lantic-aodv"] + [f"-lns3-dev-{m}-optimized" for m in NS3_MODULES] + ["-lcrypto"]
    incs = [f"-I{inc_dir}"] + [f"-I{p}" for p in (extra_includes or [])]
    cmd = [
        "g++", "-std=c++20", "-O2",
        "-DNS3_LOG_ENABLE", "-DNS3_ASSERT_ENABLE",
        *incs,
        str(source_cc),
        *libs,
        "-Wl,--disable-new-dtags",
        "-Wl,-rpath,$ORIGIN/../lib",
        "-o", str(bin_path),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Compile {out_name} failed:\n{res.stdout}\n{res.stderr}")
    return bin_path


def run_env() -> dict[str, str]:
    """Environment dict with BUILD/lib prepended to LD_LIBRARY_PATH."""
    env = os.environ.copy()
    lib_dir = str(BUILD / "lib")
    prev = env.get("LD_LIBRARY_PATH", "")
    env["LD_LIBRARY_PATH"] = f"{lib_dir}:{prev}" if prev else lib_dir
    return env
