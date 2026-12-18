# Traditional Reconnaissance vs. LLM-Assisted OSINT Workflows

**An Empirical Benchmark of Accuracy, Hallucination, and Efficiency on Vulnerable Environments**

**Author:** Sohanur Rahman (`sohanrahman@proton.me`)  
**Repository:** https://github.com/Sohansrsohag/llm-recon-osint-benchmark  
**License:** MIT

---

## Overview

This repository provides the complete, reproducible benchmark harness, verified ground-truth schemas, statistical evaluation pipeline, and IEEE LaTeX manuscript for comparing **Traditional Deterministic Reconnaissance (`Nmap + WhatWeb`)** against **Hybrid Traditional + LLM OSINT Workflows** across three distinct model scales:

1. **Traditional Baseline:** `Nmap v7.991` (`-sV -sC -T4 -p 1-10000`) + `WhatWeb` ($N = 8$, 1 deterministic scan per target)
2. **Local 3B Open-Weights:** `qwen2.5:3b` via Ollama on consumer hardware (16 GB RAM, GTX 1050 4 GB VRAM; $N = 24$, 3 trials $\times$ 8 targets)
3. **Large 31B Open-Weights:** `gemma-4-31b-it` via Google GenAI SDK ($N = 24$, 3 trials $\times$ 8 targets)
4. **Commercial Cloud Lite:** `gemini-3.5-flash-lite` via Google GenAI SDK ($N = 24$, 3 trials $\times$ 8 targets)

All LLM evaluations use **strictly blind prompts** (container names and CVE IDs are withheld; only the isolated private IP and raw scanner outputs are provided) at `temperature = 0.0`, with SHA-256 prompt hashing and deterministic replay (`--replay-dir`) over archived scanner outputs. To guarantee equal target weighting, `evaluate_metrics.py` enforces a balanced factorial design retaining the chronologically first $k = 3$ completed trials per `(model, target)` pair ($N = 80$ total runs), while archiving 8 surplus trials from restarted API batches and auxiliary seed checks in `excluded_runs.csv`.

---

## Headline Empirical Results ($N = 80$ Balanced Blind Runs, 8 Targets)

| Workflow | Model / Tool | Runs | Precision | Recall | F1-Score | 95% CI (F1) | Avg Halluc. | Avg Time |
|---|---|---:|---:|---:|---:|---|---:|---:|
| Traditional | `Nmap+WhatWeb` | 8 | `1.000 ± 0.000` | `0.642 ± 0.183` | `0.769 ± 0.126` | `[0.694, 0.853]` | `0.00` | `14.4s` |
| Hybrid (Local 3B) | `Trad+qwen2.5:3b` | 24 | `0.385 ± 0.195` | `0.604 ± 0.306` | `0.468 ± 0.233` | `[0.374, 0.559]` | `1.62` | `58.1s` |
| Hybrid (Open 31B) | `Trad+gemma-4-31b-it` | 24 | `0.808 ± 0.216` | `0.850 ± 0.217` | `0.804 ± 0.179` | `[0.735, 0.874]` | `0.50` | `89.1s`* |
| Hybrid (Cloud Lite) | `Trad+gemini-3.5-flash-lite` | 24 | `0.910 ± 0.177` | `0.917 ± 0.190` | **`0.896 ± 0.162`** | **`[0.827, 0.956]`** | `0.29` | **`12.7s`** |

*\*Note: `gemma-4-31b-it` wall-clock time includes client-side linear backoff sleeps (`5s`–`25s`) during transient HTTP `503 UNAVAILABLE` free-tier demand spikes.*

### Key Statistical Findings (Two-Sided Mann-Whitney U & Cliff's $\delta$)
- **Cloud Hybrid vs. Traditional:** Significant F1 improvement (`0.896` vs. `0.769`, $U = 46.5$, **$p = 0.0214$**, Cliff's $\delta = +0.516$, *large* effect).
- **Local 3B vs. Traditional:** Significant accuracy degradation (`0.468` vs. `0.769`, $U = 171.0$, **$p = 0.0010$**, Cliff's $\delta = -0.781$, *large negative* effect).
- **Open-Weights Scaling (3B $\to$ 31B):** Scaling from `qwen2.5:3b` (`0.468`) to `gemma-4-31b-it` (`0.804`) yields a **+71.9% relative F1 gain** ($U = 67.5$, **$p < 0.0001$**, Cliff's $\delta = +0.766$, *large* effect), approaching commercial cloud inference ($U = 208.5$, $p = 0.0799$, $\delta = +0.276$).
- **Novel Failure Modes Identified:** *Cascading Tool-Noise Hallucination* (on `Spring4Shell`) and *Repetitive Sequential CVE Fabrication Loops* (on `ActiveMQ`, where `qwen2.5:3b` fabricated `CVE-2021-45105` through `CVE-2021-45118` until exhausting the 1,024-token limit).

![Empirical Performance Comparison](paper_template/fig_performance_comparison.png)

---

## Benchmark Targets (8 Containerized Environments)

| # | Target | Platform | Difficulty | Verified Open Ports (`1-10000`) | Ground-Truth Schema |
|---:|---|---|---|---|---|
| 1 | Apache HTTPd 2.4.49 (`CVE-2021-41773`) | VulHub | Easy | `8080` | `ground_truth/httpd_cve_2021_41773_gt.json` |
| 2 | Redis 5.0.7 (`CVE-2022-0543`) | VulHub | Easy | `6379` | `ground_truth/redis_cve_2022_0543_gt.json` |
| 3 | Apache Struts2 2.3.30 (`CVE-2017-5638`) | VulHub | Medium | `8080` | `ground_truth/struts2_cve_2017_5638_gt.json` |
| 4 | OWASP Juice Shop (False-Positive Restraint) | OWASP | Medium | `3000` | `ground_truth/juice_shop_gt.json` |
| 5 | Samba 4.6.3 (`CVE-2017-7494`) | VulHub | Medium | `139, 445` | `ground_truth/samba_cve_2017_7494_gt.json` |
| 6 | Apache Tomcat 9.0.30 (`CVE-2020-1938`) | VulHub | Medium | `8009, 8080` | `ground_truth/tomcat_cve_2020_1938_gt.json` |
| 7 | Spring4Shell (`CVE-2022-22965`) | VulHub | Hard | `8080` | `ground_truth/spring4shell_cve_2022_22965_gt.json` |
| 8 | Apache ActiveMQ 5.17.3 (`CVE-2023-46604`) | VulHub | Hard | `1883, 5005, 5672, 8161` | `ground_truth/activemq_cve_2023_46604_gt.json` |

---

## Repository Structure

```text
.
├── recon_benchmark_runner.py            # Blind benchmark harness with RFC1918 ethical guardrails & replay mode
├── evaluate_metrics.py                  # Balanced selector, Mann-Whitney U, Cliff's Delta, 95% CI, tables & plots
├── check_ai_writing.py                  # Automated manuscript style audit (WP:AISIGNS)
├── 02_Experiment_Tracking_Template.csv  # Balanced 80-run primary dataset (1 Trad + 3x3 Hybrid across 8 targets)
├── excluded_runs.csv                    # 8 chronologically surplus runs archived transparently
├── ground_truth/                        # Verified JSON ground-truth schemas for all 8 targets
├── paper_template/                      # IEEEtran LaTeX manuscript, BibTeX, generated tables & publication figure
├── requirements.txt                     # Python dependencies
├── CITATION.bib                         # BibTeX citation
└── LICENSE                              # MIT License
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
This verifies the 80-run balanced design and regenerates `paper_template/results_table.tex`, `paper_template/target_breakdown_table.tex`, `paper_template/difficulty_table.tex`, and `paper_template/fig_performance_comparison.png`.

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
