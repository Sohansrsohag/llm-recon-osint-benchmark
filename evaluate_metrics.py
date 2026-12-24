#!/usr/bin/env python3
"""
Q1-Grade Statistical Evaluation & Publication Plot Generator.
Reads benchmark_results.csv and produces:
  1. Overall Mean +/- SD + 95% Bootstrap CI + Pass@3 + Token Efficiency table (paper_template/results_table.tex).
  2. Per-Target F1 & Hallucination breakdown table (paper_template/target_breakdown_table.tex).
  3. Per-Difficulty breakdown table (paper_template/difficulty_table.tex).
  4. Trial-level Mann-Whitney U + Cliff's Delta AND Target-aggregated Paired Wilcoxon Signed-Rank tests.
  5. 300-DPI dual-panel publication figure (paper_template/fig_performance_comparison.png).
"""

from pathlib import Path
import numpy as np
import pandas as pd


MODEL_ORDER = [
    "Nmap+WhatWeb",
    "Trad+qwen2.5:3b",
    "Trad+gemma-4-31b-it",
    "Trad+gemini-3.5-flash-lite",
]


def fmt_mean_sd(mean_val: float, sd_val: float) -> str:
    if pd.isna(sd_val):
        return f"{mean_val:.3f}"
    return f"{mean_val:.3f} $\\pm$ {sd_val:.3f}"


def esc(text: str) -> str:
    return str(text).replace("_", "\\_")


def cliffs_delta(x: np.ndarray, y: np.ndarray) -> float:
    """Non-parametric Cliff's Delta effect size in [-1, 1]."""
    nx, ny = len(x), len(y)
    if nx == 0 or ny == 0:
        return 0.0
    more = sum(1 for xi in x for yi in y if xi > yi)
    less = sum(1 for xi in x for yi in y if xi < yi)
    return (more - less) / (nx * ny)


def delta_label(d: float) -> str:
    ad = abs(d)
    if ad < 0.147:
        return "negligible"
    if ad < 0.33:
        return "small"
    if ad < 0.474:
        return "medium"
    return "large"


def bootstrap_ci(values: np.ndarray, n_boot: int = 5000, seed: int = 42) -> tuple[float, float]:
    rng = np.random.default_rng(seed)
    if len(values) < 2:
        v = float(values[0]) if len(values) == 1 else 0.0
        return (v, v)
    samples = rng.choice(values, size=(n_boot, len(values)), replace=True).mean(axis=1)
    lo, hi = np.percentile(samples, [2.5, 97.5])
    return (float(lo), float(hi))


def select_balanced(df: pd.DataFrame, k: int = 3) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Pre-declared selection rule for a complete-block balanced factorial design.

    1. For every (model, target) pair keep the chronologically first k completed
       trials (1 for deterministic Traditional).
    2. Retain only complete target blocks where all 4 evaluated workflows/models
       are present with their full trial quota (1 + k + k + k = 10 runs/target).
       Any surplus trials or incomplete target blocks (e.g. interrupted by
       hosted API 503 unavailability) are returned separately for transparent
       archival in excluded_runs.csv.
    """
    d = df.copy()
    notes = d["Notes"].astype(str)
    d["_batch"] = notes.str.extract(r"dir=([^;]+)")[0]
    d["_ts"] = d["_batch"].str.extract(r"_(\d{8}_\d{6})Z")[0].fillna("")
    d["_trial"] = pd.to_numeric(notes.str.extract(r"trial=(\d+)")[0], errors="coerce").fillna(1)
    d["_order"] = range(len(d))
    d = d.sort_values(["Model_or_Tool", "Target_Name", "_ts", "_trial", "_order"])
    d["_rank"] = d.groupby(["Model_or_Tool", "Target_Name"]).cumcount()
    limit = d["Workflow_Type"].eq("Traditional").map({True: 1, False: k})
    capped = d[d["_rank"] < limit].copy()

    # Enforce complete target blocks across all active models
    expected_per_target = 1 + k * (len(MODEL_ORDER) - 1)
    counts = capped.groupby("Target_Name").size()
    complete_targets = set(counts[counts == expected_per_target].index)

    keep_mask = (d["_rank"] < limit) & (d["Target_Name"].isin(complete_targets))
    helper = ["_batch", "_ts", "_trial", "_rank"]
    kept = d[keep_mask].sort_values("_order").drop(columns=helper + ["_order"])
    dropped = d[~keep_mask].sort_values("_order").drop(columns=helper + ["_order"])
    return kept, dropped


def sort_models(models: list[str]) -> list[str]:
    rank = {m: i for i, m in enumerate(MODEL_ORDER)}
    return sorted(models, key=lambda m: (rank.get(m, 99), m))


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    csv_path = base_dir / "benchmark_results.csv"
    if not csv_path.exists():
        raise FileNotFoundError(f"CSV file not found: {csv_path}")

    df = pd.read_csv(csv_path)
    evaluated = df.dropna(subset=["True_Positives", "False_Positives", "False_Negatives"]).copy()
    if evaluated.empty:
        print("[!] No scored rows found.")
        return

    num_cols = [
        "True_Positives",
        "False_Positives",
        "False_Negatives",
        "Hallucination_Count",
        "Time_Seconds",
        "API_Cost_USD",
    ]
    for col in num_cols:
        evaluated[col] = pd.to_numeric(evaluated[col], errors="coerce").fillna(0.0)

    evaluated["Precision"] = evaluated["True_Positives"] / (
        evaluated["True_Positives"] + evaluated["False_Positives"]
    ).replace(0, float("nan"))
    evaluated["Recall"] = evaluated["True_Positives"] / (
        evaluated["True_Positives"] + evaluated["False_Negatives"]
    ).replace(0, float("nan"))
    evaluated["F1_Score"] = (
        2 * evaluated["Precision"] * evaluated["Recall"]
        / (evaluated["Precision"] + evaluated["Recall"]).replace(0, float("nan"))
    )
    evaluated[["Precision", "Recall", "F1_Score"]] = evaluated[["Precision", "Recall", "F1_Score"]].fillna(0.0)

    # Extract logged token counts (tokens=in+out)
    tok = evaluated["Notes"].astype(str).str.extract(r"tokens=(\d+)\+(\d+)").astype(float)
    evaluated["Total_Tokens"] = tok[0] + tok[1]
    evaluated["Exact_Match"] = (evaluated["F1_Score"] >= 0.999).astype(int)

    # 0. Balanced design: first 3 completed trials per (model, target), 1 per Traditional target
    raw_n = len(evaluated)
    evaluated, excluded = select_balanced(evaluated, k=3)
    if not excluded.empty:
        excluded.to_csv(base_dir / "excluded_runs.csv", index=False)
        print(
            f"\n[+] Balanced selection: kept {len(evaluated)} of {raw_n} logged runs; "
            f"{len(excluded)} surplus runs archived to excluded_runs.csv"
        )
        for _, r in excluded.iterrows():
            print(f"    - excluded: {r['Model_or_Tool']} | {r['Target_Name']} | {r['Notes']}")
    else:
        print(f"\n[+] Balanced dataset verified: {len(evaluated)} runs (1 Traditional + 3x3 Hybrid per target)")
    print("\n=== Runs per model x target (after selection) ===")
    print(evaluated.groupby(["Target_Name", "Model_or_Tool"]).size().unstack(fill_value=0).to_string())

    # 1. Overall Summary Table
    grouped = evaluated.groupby(["Workflow_Type", "Model_or_Tool"], as_index=False).agg(
        Runs=("Target_Name", "count"),
        P_mean=("Precision", "mean"),
        P_sd=("Precision", "std"),
        R_mean=("Recall", "mean"),
        R_sd=("Recall", "std"),
        F1_mean=("F1_Score", "mean"),
        F1_sd=("F1_Score", "std"),
        Halluc_mean=("Hallucination_Count", "mean"),
        Tokens_mean=("Total_Tokens", "mean"),
        Time_mean=("Time_Seconds", "mean"),
    )
    order_map = {m: i for i, m in enumerate(MODEL_ORDER)}
    grouped["_ord"] = grouped["Model_or_Tool"].map(lambda m: order_map.get(m, 99))
    grouped = grouped.sort_values("_ord").drop(columns=["_ord"]).reset_index(drop=True)

    # Compute 95% Bootstrap CIs for F1 and Target-level Pass@3 (Exact F1=1.0 in >=1 of k trials)
    ci_strings = []
    pass3_strings = []
    for _, r in grouped.iterrows():
        mk = r["Model_or_Tool"]
        sub = evaluated[evaluated["Model_or_Tool"] == mk]
        vals = sub["F1_Score"].to_numpy()
        lo, hi = bootstrap_ci(vals)
        ci_strings.append(f"[{lo:.3f}, {hi:.3f}]")
        per_t_pass = sub.groupby("Target_Name")["Exact_Match"].max()
        pass3_strings.append(f"{int(per_t_pass.sum())}/{len(per_t_pass)} ({100.0 * per_t_pass.mean():.1f}\\%)")
    grouped["F1_CI95"] = ci_strings
    grouped["PassAt3_Exact"] = [s.replace("\\%", "%") for s in pass3_strings]

    print("\n=== Q1 Overall Benchmark Summary (Mean +/- SD, 95% CI, Pass@3 & Tokens) ===")
    print(grouped.round(4).to_string(index=False))

    latex_rows = []
    for idx, r in grouped.iterrows():
        tok_str = "--" if pd.isna(r["Tokens_mean"]) or r["Tokens_mean"] == 0 else f"{int(round(r['Tokens_mean']))}"
        latex_rows.append(
            f"{esc(r['Workflow_Type'])} & {esc(r['Model_or_Tool'])} & "
            f"{int(r['Runs'])} & {fmt_mean_sd(r['P_mean'], r['P_sd'])} & "
            f"{fmt_mean_sd(r['R_mean'], r['R_sd'])} & {fmt_mean_sd(r['F1_mean'], r['F1_sd'])} & "
            f"{r['F1_CI95']} & {pass3_strings[idx]} & {r['Halluc_mean']:.2f} & {tok_str} & {r['Time_mean']:.1f}s \\\\"
        )

    latex_table = (
        "\\begin{table*}[t]\n"
        "\\centering\n"
        f"\\caption{{Empirical Performance Across Workflows and Model Scales (Mean $\\pm$ SD, 95\\% Bootstrap CI, Exact-Match Pass@3, and Mean Tokens, $N={len(evaluated)}$ Runs)}}\n"
        "\\label{tab:benchmark_results}\n"
        "\\resizebox{\\textwidth}{!}{%\n"
        "\\begin{tabular}{llccccccccc}\n"
        "\\toprule\n"
        "\\textbf{Workflow} & \\textbf{Model / Tool} & \\textbf{N} & \\textbf{Precision} & "
        "\\textbf{Recall} & \\textbf{F1-Score} & \\textbf{95\\% CI (F1)} & \\textbf{Pass@3 ($\\text{F1}{=}1$)} & "
        "\\textbf{Avg Halluc.} & \\textbf{Avg Tokens} & \\textbf{Avg Time} \\\\\n"
        "\\midrule\n"
        + "\n".join(latex_rows)
        + "\n\\bottomrule\n\\end{tabular}%\n}\n\\end{table*}\n"
    )
    (base_dir / "paper_template" / "results_table.tex").write_text(latex_table, encoding="utf-8")

    # 2. Per-Target Breakdown Table
    active_models = sort_models(list(evaluated["Model_or_Tool"].unique()))
    per_target = evaluated.groupby(["Target_Name", "Difficulty", "Model_or_Tool"], as_index=False).agg(
        F1=("F1_Score", "mean"),
        Halluc=("Hallucination_Count", "mean"),
    )
    targets = evaluated[["Target_Name", "Platform", "Difficulty"]].drop_duplicates()

    col_headers = {
        "Nmap+WhatWeb": "Traditional",
        "Trad+qwen2.5:3b": "Local 3B (Qwen2.5)",
        "Trad+gemma-4-31b-it": "Open 31B (Gemma 4)",
        "Trad+gemini-3.5-flash-lite": "Cloud (Gemini 3.5)",
    }

    target_rows = []
    for _, t in targets.iterrows():
        tname = t["Target_Name"]
        sub = per_target[per_target["Target_Name"] == tname]
        cells = []
        for mk in active_models:
            m = sub[sub["Model_or_Tool"] == mk]
            cells.append("--" if m.empty else f"{m['F1'].values[0]:.3f} ({m['Halluc'].values[0]:.1f})")
        target_rows.append(
            f"{esc(tname)} & {esc(t['Platform'])} & {t['Difficulty']} & " + " & ".join(cells) + " \\\\"
        )

    col_spec = "lll" + "c" * len(active_models)
    header_cols = " & ".join(f"\\textbf{{{col_headers.get(m, esc(m))}}}" for m in active_models)
    target_tex = (
        "\\begin{table*}[t]\n"
        "\\centering\n"
        "\\caption{Per-Target Mean F1-Score and Average Hallucinations: Format is F1 (Avg Halluc.)}\n"
        "\\label{tab:target_breakdown}\n"
        "\\resizebox{\\textwidth}{!}{%\n"
        f"\\begin{{tabular}}{{{col_spec}}}\n"
        "\\toprule\n"
        f"\\textbf{{Target}} & \\textbf{{Platform}} & \\textbf{{Diff.}} & {header_cols} \\\\\n"
        "\\midrule\n"
        + "\n".join(target_rows)
        + "\n\\bottomrule\n\\end{tabular}%\n}\n\\end{table*}\n"
    )
    (base_dir / "paper_template" / "target_breakdown_table.tex").write_text(target_tex, encoding="utf-8")

    # 3. Per-Difficulty Stratified Table
    diff_order = ["Easy", "Medium", "Hard"]
    diff_rows = []
    print("\n=== Difficulty-Stratified Mean F1 (Avg Halluc.) ===")
    for diff in diff_order:
        dsub = evaluated[evaluated["Difficulty"] == diff]
        if dsub.empty:
            continue
        cells = []
        txt_parts = []
        for mk in active_models:
            ms = dsub[dsub["Model_or_Tool"] == mk]
            if ms.empty:
                cells.append("--")
                txt_parts.append(f"{mk}=--")
            else:
                f1m = ms["F1_Score"].mean()
                hm = ms["Hallucination_Count"].mean()
                cells.append(f"{f1m:.3f} ({hm:.2f})")
                txt_parts.append(f"{mk}={f1m:.3f} ({hm:.2f})")
        print(f"  {diff:6s}: " + " | ".join(txt_parts))
        n_t = dsub["Target_Name"].nunique()
        diff_rows.append(f"{diff} ({n_t} targets) & " + " & ".join(cells) + " \\\\")

    diff_tex = (
        "\\begin{table}[t]\n"
        "\\centering\n"
        "\\caption{Difficulty-Stratified Mean F1-Score (Avg Hallucinations/Run)}\n"
        "\\label{tab:difficulty_breakdown}\n"
        "\\resizebox{\\columnwidth}{!}{%\n"
        f"\\begin{{tabular}}{{l{'c' * len(active_models)}}}\n"
        "\\toprule\n"
        f"\\textbf{{Difficulty}} & {header_cols} \\\\\n"
        "\\midrule\n"
        + "\n".join(diff_rows)
        + "\n\\bottomrule\n\\end{tabular}%\n}\n\\end{table}\n"
    )
    (base_dir / "paper_template" / "difficulty_table.tex").write_text(diff_tex, encoding="utf-8")

    # 4. Dual-Level Non-Parametric Statistical Tests (Trial-Level + Target-Aggregated Paired)
    try:
        from scipy.stats import mannwhitneyu, wilcoxon

        print("\n=== Trial-Level Pairwise Mann-Whitney U & Cliff's Delta (F1-Score) ===")
        for i in range(len(active_models)):
            for j in range(i + 1, len(active_models)):
                a = evaluated.loc[evaluated["Model_or_Tool"] == active_models[i], "F1_Score"].to_numpy()
                b = evaluated.loc[evaluated["Model_or_Tool"] == active_models[j], "F1_Score"].to_numpy()
                stat, p_val = mannwhitneyu(a, b, alternative="two-sided")
                d = cliffs_delta(b, a)
                print(
                    f"  {active_models[i]} vs {active_models[j]}: "
                    f"U={stat:.1f}, p={p_val:.5f}, Cliff's d={d:+.3f} ({delta_label(d)})"
                )

        tmean = evaluated.groupby(["Target_Name", "Model_or_Tool"])["F1_Score"].mean().unstack()
        print(f"\n=== Target-Aggregated (N={len(tmean)} Independent Targets) Paired Wilcoxon Signed-Rank ===")
        for i in range(len(active_models)):
            for j in range(i + 1, len(active_models)):
                a = tmean[active_models[i]].to_numpy()
                b = tmean[active_models[j]].to_numpy()
                diff = b - a
                if np.all(diff == 0):
                    print(f"  {active_models[i]} vs {active_models[j]}: identical")
                else:
                    w_stat, w_p = wilcoxon(a, b, zero_method="wilcox", alternative="two-sided")
                    wins = int(np.sum(diff > 0))
                    losses = int(np.sum(diff < 0))
                    ties = int(np.sum(diff == 0))
                    print(
                        f"  {active_models[i]} vs {active_models[j]}: "
                        f"W={w_stat:.1f}, p={w_p:.4f}, mean_diff={diff.mean():+.4f} "
                        f"(wins/losses/ties={wins}/{losses}/{ties})"
                    )
    except ImportError:
        pass

    # 5. 300-DPI Dual-Panel Publication Figure
    try:
        import matplotlib.pyplot as plt

        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.2, 4.6))
        short_labels = []
        for _, r in grouped.iterrows():
            m = r["Model_or_Tool"]
            if "gemini" in m:
                short_labels.append("Cloud Lite\n(Gemini 3.5)")
            elif "gemma" in m:
                short_labels.append("Open 31B\n(Gemma 4)")
            elif "qwen" in m:
                short_labels.append("Local 3B\n(Qwen2.5:3b)")
            else:
                short_labels.append("Traditional\n(Nmap+WhatWeb)")

        x = list(range(len(short_labels)))
        width = 0.25

        ax1.bar([i - width for i in x], grouped["P_mean"], yerr=grouped["P_sd"].fillna(0), width=width, capsize=3, label="Precision")
        ax1.bar(x, grouped["R_mean"], yerr=grouped["R_sd"].fillna(0), width=width, capsize=3, label="Recall")
        ax1.bar([i + width for i in x], grouped["F1_mean"], yerr=grouped["F1_sd"].fillna(0), width=width, capsize=3, label="F1-Score")
        ax1.set_xticks(x)
        ax1.set_xticklabels(short_labels, fontsize=8.5)
        ax1.set_ylim(0, 1.20)
        ax1.set_ylabel("Score (Mean ± SD)")
        ax1.set_title("(a) Accuracy Metrics Across Workflows & Model Scales")
        ax1.grid(axis="y", linestyle="--", alpha=0.4)
        ax1.legend(loc="lower right", fontsize=8)

        ax2.bar([i - 0.18 for i in x], grouped["Halluc_mean"], width=0.34, color="#d62728", label="Avg Hallucinations / Run")
        ax2.set_xticks(x)
        ax2.set_xticklabels(short_labels, fontsize=8.5)
        ax2.set_ylim(0, max(3.9, float(grouped["Halluc_mean"].max()) * 1.22))
        ax2.set_ylabel("Avg Hallucinations / Run", color="#d62728")
        ax2.set_title("(b) Hallucination Rate vs. Execution Time")
        ax2.grid(axis="y", linestyle="--", alpha=0.4)

        ax2_r = ax2.twinx()
        ax2_r.plot(x, grouped["Time_mean"], color="#1f77b4", marker="o", linewidth=2, label="Avg Time (s)")
        ax2_r.set_ylim(0, max(125.0, float(grouped["Time_mean"].max()) * 1.15))
        ax2_r.set_ylabel("Avg Execution Time (s)", color="#1f77b4")

        lines1, labels1 = ax2.get_legend_handles_labels()
        lines2, labels2 = ax2_r.get_legend_handles_labels()
        ax2.legend(lines1 + lines2, labels1 + labels2, loc="upper right", fontsize=8)

        plt.tight_layout()
        chart_path = base_dir / "paper_template" / "fig_performance_comparison.png"
        plt.savefig(chart_path, dpi=300)
        print(f"\n[+] Exported LaTeX tables & 300-DPI dual-panel figure: {chart_path}")
    except ImportError:
        print("[i] matplotlib not installed; skipping chart generation.")


if __name__ == "__main__":
    main()
