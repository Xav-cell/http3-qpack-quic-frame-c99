#!/usr/bin/env python3
"""Run build/bench_h3_quic and render 300-DPI 4-panel Matplotlib benchmark chart."""
import json
import os
import subprocess
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def main() -> None:
    os.makedirs("benchmarks", exist_ok=True)
    proc = subprocess.run(["./build/bench_h3_quic"], capture_output=True, text=True, check=True)
    data = json.loads(proc.stdout)

    json_path = os.path.join("benchmarks", "http3_qpack_quic_bench.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    plt.rcParams.update({
        "font.size": 9.5,
        "axes.titlesize": 11,
        "axes.titleweight": "bold",
        "axes.labelsize": 9.5,
        "axes.grid": True,
        "grid.alpha": 0.3,
        "grid.linestyle": "--",
    })

    fig, axes = plt.subplots(2, 2, figsize=(13.5, 8.8), dpi=300)
    fig.suptitle(
        "http3-qpack-quic-frame-c99: RFC 9000 QUIC Wire & RFC 9204 HTTP/3 QPACK Benchmarks (ISO C99)",
        fontsize=13.0,
        fontweight="bold",
        y=0.98,
    )

    # Panel A: QUIC Varint & Core Frame Encode+Decode Throughput
    ax = axes[0, 0]
    frms = data["quic_frame_mfps"]
    flabels = [r["frame"] for r in frms]
    fvals = [r["mfps_roundtrip"] for r in frms]
    colors_a = ["#2563eb", "#0891b2", "#059669", "#7c3aed"]
    bars = ax.bar(flabels, fvals, color=colors_a, width=0.52, edgecolor="#1e293b", linewidth=0.7)
    ax.set_ylim(0, max(fvals) * 1.2)
    ax.set_ylabel("Encode + Decode Rate (M-frames/sec)")
    ax.set_title("A. RFC 9000 QUIC Core Frame Round-Trip Throughput")
    for bar, val in zip(bars, fvals):
        ax.text(
            bar.get_x() + bar.get_width() / 2.0,
            bar.get_height() + max(fvals) * 0.025,
            f"{val:.1f} M/s",
            ha="center",
            va="bottom",
            fontsize=8.6,
            fontweight="bold",
        )

    # Panel B: HTTP/3 QPACK Wire Size Comparison (1,000 REST/API Requests)
    ax = axes[0, 1]
    qb = data["qpack_bench"]
    raw_kb = qb["raw_http1_bytes"] / 1024.0
    m_labels = ["Raw HTTP/1.1"] + [m["mode"] for m in qb["modes"]]
    m_kbs = [raw_kb] + [m["wire_bytes"] / 1024.0 for m in qb["modes"]]
    m_sav = [0.0] + [m["savings_pct"] for m in qb["modes"]]
    colors_b = ["#64748b", "#3b82f6", "#0284c7", "#059669"]
    bars = ax.bar(m_labels, m_kbs, color=colors_b, width=0.55, edgecolor="#1e293b", linewidth=0.7)
    ax.set_ylim(0, raw_kb * 1.24)
    ax.set_ylabel("Total Wire Payload (KiB / 1,000 Requests)")
    ax.set_title("B. RFC 9204 QPACK Compression (1,000 REST Requests)")
    ax.tick_params(axis="x", labelsize=8.3)
    for bar, kb, sav in zip(bars, m_kbs, m_sav):
        txt = f"{kb:.1f} KiB" if sav == 0.0 else f"{kb:.1f} KiB\n(-{sav:.1f}%)"
        ax.text(
            bar.get_x() + bar.get_width() / 2.0,
            bar.get_height() + raw_kb * 0.025,
            txt,
            ha="center",
            va="bottom",
            fontsize=8.3,
            fontweight="bold",
        )

    # Panel C: QPACK Encode vs Decode Throughput (MiB/s)
    ax = axes[1, 0]
    modes = qb["modes"]
    xm = np.arange(len(modes))
    w = 0.34
    enc_vals = [m["encode_mbs"] for m in modes]
    dec_vals = [m["decode_mbs"] for m in modes]
    b1 = ax.bar(xm - w / 2, enc_vals, width=w, color="#2563eb", edgecolor="#1e293b", linewidth=0.7, label="Encode (MiB/s)")
    b2 = ax.bar(xm + w / 2, dec_vals, width=w, color="#dc2626", edgecolor="#1e293b", linewidth=0.7, label="Decode (MiB/s)")
    ax.set_xticks(xm)
    ax.set_xticklabels([m["mode"] for m in modes], fontsize=8.8)
    ax.set_ylabel("Throughput (MiB/s of Raw HTTP/1.1)")
    ax.set_title("C. QPACK Header Block Encode & Decode Speed")
    max_y = max(max(enc_vals), max(dec_vals))
    ax.set_ylim(0, max_y * 1.22)
    for bars_g in (b1, b2):
        for bar in bars_g:
            v = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2.0, v + max_y * 0.02, f"{v:.0f}",
                    ha="center", va="bottom", fontsize=8.2, fontweight="bold")
    ax.legend(loc="upper left", framealpha=0.92, fontsize=8.5)

    # Panel D: QPACK Dynamic Table Warm-Up (Wire Bytes per Request)
    ax = axes[1, 1]
    wc = np.array(qb["warmup_curve"])
    raw_per_req = qb["raw_http1_bytes"] / qb["requests"]
    ax.plot(wc[:, 0], wc[:, 1], marker="o", linewidth=2.2, color="#059669", label="QPACK Static+Dynamic+Huffman")
    ax.axhline(raw_per_req, color="#64748b", linestyle="--", linewidth=1.4, label=f"Raw HTTP/1.1 Avg ({raw_per_req:.0f} B)")
    ax.set_xscale("log")
    ax.set_xlabel("Request Sequence # (log scale)")
    ax.set_ylabel("Wire Bytes per Request")
    ax.set_title("D. Dynamic Ring Table Warm-Up Across Request Stream")
    ax.set_ylim(0, raw_per_req * 1.25)
    ax.legend(loc="center right", framealpha=0.92, fontsize=8.5)

    plt.tight_layout(rect=[0, 0, 1, 0.95])
    out_png = os.path.join("benchmarks", "http3_qpack_quic_bench.png")
    fig.savefig(out_png, dpi=300)
    plt.close(fig)
    print(f"Wrote {json_path} and {out_png}")


if __name__ == "__main__":
    main()
