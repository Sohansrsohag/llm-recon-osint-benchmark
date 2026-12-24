#!/usr/bin/env python3
"""
Generates two 300-DPI IEEE/ACM publication figures:
  1. paper_template/fig_architecture_pipeline.png (Figure 1: System Architecture & NVD Guardrail)
  2. paper_template/fig_failure_case_studies.png  (Figure 3: Forensic Failure Modes & Guardrail Mitigation)
"""

from pathlib import Path
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch


def draw_box(ax, x, y, w, h, title, body, fc="#f8fafc", ec="#334155", title_color="#0f172a", lw=1.4, title_fs=9.5, body_fs=8.0):
    box = FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.012,rounding_size=0.018",
        facecolor=fc, edgecolor=ec, linewidth=lw,
    )
    ax.add_patch(box)
    ax.text(
        x + w / 2, y + h - 0.032, title,
        ha="center", va="top", fontsize=title_fs, fontweight="bold", color=title_color,
    )
    ax.text(
        x + w / 2, y + (h - 0.05) / 2, body,
        ha="center", va="center", fontsize=body_fs, color="#1e293b", linespacing=1.32,
    )


def draw_arrow(ax, x1, y1, x2, y2, color="#475569", lw=1.6):
    arr = FancyArrowPatch(
        (x1, y1), (x2, y2),
        arrowstyle="-|>,head_length=6,head_width=3.6",
        linewidth=lw, color=color, mutation_scale=1.0,
    )
    ax.add_patch(arr)


def make_architecture_figure(out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(12.4, 3.8))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Stage 1: Isolated Lab & Scanners
    draw_box(
        ax, 0.015, 0.14, 0.215, 0.74,
        "1. Isolated Target & Scanners",
        "Air-Gapped Docker Bridge\n(RFC1918 IP Guardrail)\n\n"
        "• VulHub & OWASP Containers\n"
        "• Nmap v7.991 (-sV -sC -p1-10k)\n"
        "• WhatWeb HTTP Fingerprinting\n"
        "• Archived Logs (archived_scans/)",
        fc="#eff6ff", ec="#2563eb", title_color="#1d4ed8",
    )

    # Stage 2: Strictly Blind Multi-Tier LLMs
    draw_box(
        ax, 0.265, 0.14, 0.225, 0.74,
        "2. Strictly Blind LLM Triage",
        "Target Name & CVE Hints Withheld\n(SHA-256 Hash, temp = 0.0)\n\n"
        "• Local 3B: qwen2.5:3b (Ollama)\n"
        "• Open 31B: gemma-4-31b-it\n"
        "• Cloud API: gemini-3.5-flash-lite\n"
        "• Structured JSON Hypothesis",
        fc="#fefce8", ec="#ca8a04", title_color="#a16207",
    )

    # Stage 3: Deterministic NVD 2.0 Guardrail
    draw_box(
        ax, 0.525, 0.14, 0.235, 0.74,
        "3. NIST NVD 2.0 Guardrail",
        "Zero Ground-Truth Access\n\n"
        "• G1: Truncated-JSON Recovery\n"
        "• G2: Nmap Open-Port Grounding\n"
        "• G3: Strict CVE-YYYY-NNNN Syntax\n"
        "• G4: NVD CPE Product & Version\n"
        "      Range Consistency Filter",
        fc="#ecfdf5", ec="#059669", title_color="#047857",
    )

    # Stage 4: Dual-Level Statistical Scoring
    draw_box(
        ax, 0.795, 0.14, 0.19, 0.74,
        "4. Dual-Level Evaluation",
        "Balanced Design (k = 3 Trials)\n\n"
        "• Precision, Recall, F1\n"
        "• Exact-Match Pass@3\n"
        "• Hallucinations & Tokens\n"
        "• Mann-Whitney U / Cliff's d\n"
        "• Target-Paired Wilcoxon W",
        fc="#f5f3ff", ec="#7c3aed", title_color="#6d28d9",
    )

    draw_arrow(ax, 0.232, 0.51, 0.263, 0.51, color="#2563eb")
    draw_arrow(ax, 0.492, 0.51, 0.523, 0.51, color="#ca8a04")
    draw_arrow(ax, 0.762, 0.51, 0.793, 0.51, color="#059669")

    #Deterministic baseline bypass arrow along bottom
    ax.annotate(
        "Deterministic Baseline (Nmap+WhatWeb Direct Scoring)",
        xy=(0.89, 0.135), xytext=(0.12, 0.045),
        fontsize=8.0, fontweight="bold", color="#334155",
        arrowprops=dict(arrowstyle="-|>", color="#64748b", lw=1.2, ls="--", connectionstyle="arc3,rad=0.05"),
    )

    plt.tight_layout(pad=0.3)
    plt.savefig(out_path, dpi=300)
    plt.close(fig)


def make_case_study_figure(out_path: Path) -> None:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.6, 4.5))
    for ax in (ax1, ax2):
        ax.set_xlim(0, 1)
        ax.set_ylim(0, 1)
        ax.axis("off")

    # Panel A: Cascading Tool-Noise Hallucination (Spring4Shell)
    ax1.text(0.5, 0.96, "(a) Case Study 1: Cascading Tool-Noise Hallucination (Spring4Shell)",
             ha="center", va="top", fontsize=10, fontweight="bold", color="#0f172a")
    draw_box(
        ax1, 0.03, 0.66, 0.94, 0.25,
        "Blind Scanner Input (Nmap + WhatWeb)",
        "Nmap: 8080/tcp open nagios-nsca Nagios NSCA [Misidentified non-HTTP probe]\n"
        "WhatWeb: http://172.18.0.2:8080 [200 OK] Java, JSESSIONID (Spring 5.3.17 hidden)",
        fc="#f1f5f9", ec="#475569", title_fs=8.3, body_fs=7.4,
    )
    draw_box(
        ax1, 0.03, 0.35, 0.94, 0.26,
        "Raw Local 3B (qwen2.5:3b) -> F1 = 0.400, Halluc. = 2",
        '• Trusts misidentified "nagios-nsca" probe without cross-checking HTTP evidence\n'
        '• Fabricates unrelated CVEs: "CVE-2017-15719", "CVE-2017-15718" (Trial 1);\n'
        '  "CVE-2017-15159", "CVE-2017-15160" (Trials 2-3) [Cloud & 31B emit 0 CVEs]',
        fc="#fef2f2", ec="#dc2626", title_color="#b91c1c", title_fs=8.3, body_fs=7.4,
    )
    draw_box(
        ax1, 0.03, 0.04, 0.94, 0.26,
        "Post-Guardrail (NIST NVD Rule G4) -> F1 = 0.667, Halluc. = 0",
        "• HTTP NSE/WhatWeb evidence overrides misidentified 'nagios-nsca' port label\n"
        "• NVD CPE lookup for CVE-2017-15719 / 15159 -> product mismatch vs. Java HTTP\n"
        "• Rejects both fabricated CVEs; retains verified TCP port 8080 (0 false alerts)",
        fc="#ecfdf5", ec="#059669", title_color="#047857", title_fs=8.3, body_fs=7.4,
    )
    draw_arrow(ax1, 0.5, 0.655, 0.5, 0.615, color="#dc2626")
    draw_arrow(ax1, 0.5, 0.345, 0.5, 0.305, color="#059669")

    # Panel B: Sequential CVE Fabrication Loop (ActiveMQ)
    ax2.text(0.5, 0.96, "(b) Case Study 2: Repetitive Sequential CVE Loop (ActiveMQ 5.17.3)",
             ha="center", va="top", fontsize=10, fontweight="bold", color="#0f172a")
    draw_box(
        ax2, 0.03, 0.66, 0.94, 0.25,
        "Blind Scanner Input (Multi-Protocol Host, Version Hidden)",
        "Nmap: 1883/tcp open mqtt (ActiveMQ/Advisory/MasterBroker) | 5005/tcp open jdwp\n"
        "      5672/tcp open amqp? | 8161/tcp open http Jetty (realm=ActiveMQRealm)",
        fc="#f1f5f9", ec="#475569", title_fs=8.3, body_fs=7.4,
    )
    draw_box(
        ax2, 0.03, 0.35, 0.94, 0.26,
        "Raw Local 3B (qwen2.5:3b) -> F1 = 0.000, Halluc. = 16.7/run (Truncated)",
        '• Enumerates ports [1883, 5005, 5672, 8161], then enters degeneration loop:\n'
        '• "CVE-2021-44228", "CVE-2021-45046", "CVE-2021-45105", "CVE-2021-45106" ...\n'
        '  ... "CVE-2021-45118", "CVE-2021-4 [Broken JSON -> 100% parse failure]',
        fc="#fef2f2", ec="#dc2626", title_color="#b91c1c", title_fs=8.3, body_fs=7.4,
    )
    draw_box(
        ax2, 0.03, 0.04, 0.94, 0.26,
        "Post-Guardrail (Rules G1 + G2 + G4) -> F1 = 0.889, Halluc. = 0",
        "• G1/G2 recover and verify all 4 open TCP ports [1883, 5005, 5672, 8161]\n"
        "• G4 checks NVD: CVE-2021-44228/45046/45105 = apache:log4j (not in banner);\n"
        "  CVE-2021-45106..45118 = non-ActiveMQ -> 100% loop hallucinations filtered",
        fc="#ecfdf5", ec="#059669", title_color="#047857", title_fs=8.3, body_fs=7.4,
    )
    draw_arrow(ax2, 0.5, 0.655, 0.5, 0.615, color="#dc2626")
    draw_arrow(ax2, 0.5, 0.345, 0.5, 0.305, color="#059669")

    plt.tight_layout(pad=0.35)
    plt.savefig(out_path, dpi=300)
    plt.close(fig)


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    make_architecture_figure(base_dir / "paper_template" / "fig_architecture_pipeline.png")
    make_case_study_figure(base_dir / "paper_template" / "fig_failure_case_studies.png")
    print("[+] Generated 300-DPI fig_architecture_pipeline.png and fig_failure_case_studies.png")


if __name__ == "__main__":
    main()
