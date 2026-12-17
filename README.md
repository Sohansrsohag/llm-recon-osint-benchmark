# Traditional Reconnaissance vs. LLM-Assisted OSINT Workflows

**An Empirical Benchmark of Accuracy, Hallucination, and Efficiency on Vulnerable Environments**

**Author:** Sohanur Rahman (`sohanrahman@proton.me`)  
**Repository:** https://github.com/Sohansrsohag/llm-recon-osint-benchmark  
**License:** MIT

---

## Overview

This repository provides the complete, reproducible benchmark harness, verified ground-truth schemas, statistical evaluation pipeline, and IEEE LaTeX manuscript for comparing **Traditional Deterministic Reconnaissance (`Nmap + WhatWeb`)** against **Hybrid Traditional + LLM OSINT Workflows** across three distinct model scales:

1. **Traditional Baseline:** `Nmap v7.991` (`-sV -sC -T4 -p 1-10000`) + `WhatWeb`
2. **Local 3B Open-Weights:** `qwen2.5:3b` (via Ollama on consumer hardware: 16 GB RAM, GTX 1050 4 GB VRAM)
3. **Large 31B Open-Weights:** `gemma-4-31b-it` (via Google GenAI SDK)
4. **Commercial Cloud Lite:** `gemini-3.5-flash-lite` (via Google GenAI SDK)

All LLM evaluations use **strictly blind prompts** (container names and CVE IDs are withheld; only the isolated private IP and raw scanner outputs are provided) at `temperature = 0.0`, with SHA-256 prompt hashing and deterministic replay (`--replay-dir`) over archived scanner outputs.

---

## Headline Empirical Results ($N = 88$ Verified Blind Runs, 8 Targets)

| Workflow | Model / Tool | Runs | Precision | Recall | F1-Score | 95% CI (F1) | Avg Halluc. | Avg Time |
|---|---|---:|---:|---:|---:|---|---:|---:|
| Traditional | `Nmap+WhatWeb` | 8 | `1.000 ± 0.000` | `0.642 ± 0.183` | `0.769 ± 0.126` | `[0.694, 0.853]` | `0.00` | `14.4s` |
| Hybrid (Local 3B) | `Trad+qwen2.5:3b` | 25 | `0.383 ± 0.191` | `0.600 ± 0.300` | `0.465 ± 0.229` | `[0.377, 0.551]` | `1.64` | `57.8s` |
| Hybrid (Open 31B) | `Trad+gemma-4-31b-it` | 27 | `0.830 ± 0.212` | `0.867 ± 0.209` | `0.826 ± 0.180` | `[0.759, 0.890]` | `0.44` | `86.2s` |
| Hybrid (Cloud Lite) | `Trad+gemini-3.5-flash-lite` | 28 | `0.923 ± 0.167` | `0.911 ± 0.195` | **`0.899 ± 0.160`** | **`[0.838, 0.952]`** | `0.25` | **`11.5s`** |

### Key Statistical Findings (Two-Sided Mann-Whitney U & Cliff's $\delta$)
- **Cloud Hybrid vs. Traditional:** Significant F1 improvement (`0.899` vs. `0.769`, $U = 54.0$, **$p = 0.0168$**, Cliff's $\delta = +0.518$, *large* effect).
- **Local 3B vs. Traditional:** Significant accuracy degradation (`0.465` vs. `0.769`, $U = 179.0$, **$p = 0.0008$**, Cliff's $\delta = -0.790$, *large negative* effect).
- **Open-Weights Scaling (3B $\to$ 31B):** Scaling from `qwen2.5:3b` (`0.465`) to `gemma-4-31b-it` (`0.826`) yields a **+77.6% relative F1 gain** ($U = 67.5$, **$p < 0.0001$**, Cliff's $\delta = +0.800$, *large* effect), closing most of the gap to commercial cloud inference ($p = 0.1368$, $\delta = +0.214$).
- **Novel Failure Modes Identified:** *Cascading Tool-Noise Hallucination* (on `Spring4Shell`) and *Repetitive Sequential CVE Fabrication Loops* (on `ActiveMQ`, where `qwen2.5:3b` fabricated `CVE-2021-45105` through `CVE-2021-45118` until exhausting the 1,024-token limit).

![Empirical Performance Comparison](paper_template/fig_performance_comparison.png)

---

## Benchmark Targets (8 Containerized Environments)

| # | Target | Platform | Difficulty | Ground-Truth Schema |
|---:|---|---|---|---|
| 1 | Apache HTTPd 2.4.49 (`CVE-2021-41773`) | VulHub | Easy | `ground_truth/httpd_cve_2021_41773_gt.json` |
| 2 | Redis 5.0.7 (`CVE-2022-0543`) | VulHub | Easy | `ground_truth/redis_cve_2022_0543_gt.json` |
| 3 | Apache Struts2 2.3.30 (`CVE-2017-5638`) | VulHub | Medium | `ground_truth/struts2_cve_2017_5638_gt.json` |
| 4 | OWASP Juice Shop (False-Positive Restraint) | OWASP | Medium | `ground_truth/juice_shop_gt.json` |
| 5 | Samba 4.6.3 (`CVE-2017-7494`) | VulHub | Medium | `ground_truth/samba_cve_2017_7494_gt.json` |
| 6 | Apache Tomcat 9.0.30 (`CVE-2020-1938`) | VulHub | Medium | `ground_truth/tomcat_cve_2020_1938_gt.json` |
| 7 | Spring4Shell (`CVE-2022-22965`) | VulHub | Hard | `ground_truth/spring4shell_cve_2022_22965_gt.json` |
| 8 | Apache ActiveMQ 5.17.3 (`CVE-2023-46604`) | VulHub | Hard | `ground_truth/activemq_cve_2023_46604_gt.json` |

---

## Repository Structure

```text
.
├── recon_benchmark_runner.py         # Blind benchmark harness with RFC1918 ethical guardrails & replay mode
├── evaluate_metrics.py               # Mann-Whitney U, Cliff's Delta, 95% Bootstrap CI, LaTeX tables & 300-DPI plots
├── check_ai_writing.py               # Automated manuscript style audit (WP:AISIGNS)
├── 02_Experiment_Tracking_Template.csv  # All 88 verified blind benchmark runs
├── ground_truth/                     # Verified JSON ground-truth schemas for all 8 targets
├── paper_template/                   # IEEEtran LaTeX manuscript, BibTeX, generated tables & publication figure
├── requirements.txt                  # Python dependencies
├── CITATION.bib                      # BibTeX citation
└── LICENSE                           # MIT License
```

---

## Reproducing the Benchmark

### 1. Environment Setup
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Create a local `.env` file (never commit it) with your API key if evaluating hosted models:
```bash
OPENAI_API_KEY=your_api_key_here
```

### 2. Recompute Tables, Statistics & Publication Figures
```bash
python3 evaluate_metrics.py
```
This regenerates `paper_template/results_table.tex`, `paper_template/target_breakdown_table.tex`, `paper_template/difficulty_table.tex`, and `paper_template/fig_performance_comparison.png`.

### 3. Run a New Blind Evaluation Against a Local Container
```bash
python3 recon_benchmark_runner.py \
  --target-name Tomcat_CVE_2020_1938 \
  --target-ip 172.18.0.2 \
  --platform VulHub \
  --difficulty Medium \
  --workflow Hybrid_Trad_Plus_LLM \
  --model gemini-3.5-flash-lite \
  --trials 3 \
  --ground-truth ground_truth/tomcat_cve_2020_1938_gt.json
```

---

## Ethical Compliance & Safety

`recon_benchmark_runner.py` enforces an RFC1918 private-IP guardrail (`is_private_lab_ip`) that refuses to scan public/external IP addresses. All experiments in this repository were conducted strictly on isolated local Docker bridge networks against intentionally vulnerable open-source lab containers (VulHub and OWASP Juice Shop).

---

## Citation

If you use this benchmark, dataset, or evaluation harness in your research, please cite:

```bibtex
@misc{rahman2026reconbenchmark,
  author       = {Sohanur Rahman},
  title        = {Traditional Reconnaissance vs. LLM-Assisted OSINT Workflows: An Empirical Benchmark of Accuracy, Hallucination, and Efficiency on Vulnerable Environments},
  year         = {2026},
  publisher    = {GitHub},
  howpublished = {\url{https://github.com/Sohansrsohag/llm-recon-osint-benchmark}}
}
```
