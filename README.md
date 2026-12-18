# Traditional Reconnaissance vs. LLM-Assisted OSINT Workflows

**An Empirical Benchmark of Accuracy, Hallucination, and Efficiency on Vulnerable Environments**

**Author:** Sohanur Rahman (`sohanrahman@proton.me`)  
**Repository:** https://github.com/Sohansrsohag/llm-recon-osint-benchmark  
**License:** MIT

---

## Overview

This repository contains the complete, artifact-evaluation-ready benchmark harness, archived deterministic scanner outputs (`archived_scans/`), verified ground-truth schemas (`ground_truth/`), dual-level statistical evaluation pipeline (`evaluate_metrics.py`), and IEEE LaTeX manuscript (`paper_template/`) comparing **Traditional Deterministic Reconnaissance (`Nmap + WhatWeb`)** against **Hybrid Traditional + LLM OSINT Workflows** across three deployment tiers:

1. **Traditional Baseline:** `Nmap v7.991` (`-sV -sC -T4 -p 1-10000`) + `WhatWeb` ($N = 8$, 1 deterministic scan per target)
2. **Local 3B Open-Weights:** `qwen2.5:3b` via Ollama v0.40.23 on consumer hardware (16 GB RAM, GTX 1050 4 GB VRAM; $N = 24$, 3 trials $\times$ 8 targets)
3. **Hosted 31B Open-Weights:** `gemma-4-31b-it` via Google GenAI SDK ($N = 24$, 3 trials $\times$ 8 targets)
4. **Commercial Cloud Lite:** `gemini-3.5-flash-lite` via Google GenAI SDK ($N = 24$, 3 trials $\times$ 8 targets)

All LLM evaluations enforce **strictly blind prompts** (container names and CVE IDs withheld; only isolated private IP and raw scanner outputs supplied) at `temperature = 0.0`, with SHA-256 prompt hashing and deterministic `--replay-dir` execution. `evaluate_metrics.py` enforces a balanced factorial design retaining the chronologically first $k = 3$ completed trials per `(model, target)` pair ($N = 80$ primary runs), while archiving 8 surplus trials from restarted API batches and auxiliary seed checks in `excluded_runs.csv`.

---

## Headline Empirical Results ($N = 80$ Balanced Blind Runs, 8 Targets)

| Workflow | Model / Tool | Runs | Precision | Recall | F1-Score | 95% CI (F1) | Pass@3 (`F1=1`) | Avg Halluc. | Avg Tokens | Avg Time |
|---|---|---:|---:|---:|---:|---|---:|---:|---:|---:|
| Traditional | `Nmap+WhatWeb` | 8 | `1.000 ± 0.000` | `0.642 ± 0.183` | `0.769 ± 0.126` | `[0.694, 0.853]` | `1/8 (12.5%)` | `0.00` | `--` | `14.4s` |
| Hybrid (Local 3B) | `Trad+qwen2.5:3b` | 24 | `0.385 ± 0.195` | `0.604 ± 0.306` | `0.468 ± 0.233` | `[0.374, 0.559]` | `0/8 (0.0%)` | `1.62` | `1,430` | `58.1s` |
| Hybrid (Open 31B) | `Trad+gemma-4-31b-it` | 24 | `0.808 ± 0.216` | `0.850 ± 0.217` | `0.804 ± 0.179` | `[0.735, 0.874]` | `3/8 (37.5%)` | `0.50` | `1,525` | `89.1s`* |
| Hybrid (Cloud Lite) | `Trad+gemini-3.5-flash-lite` | 24 | `0.910 ± 0.177` | `0.917 ± 0.190` | **`0.896 ± 0.162`** | **`[0.827, 0.956]`** | **`6/8 (75.0%)`** | `0.29` | `1,492` | **`12.7s`** |

*\*Note: `gemma-4-31b-it` wall-clock latency includes client-side linear backoff sleeps (`5s`–`25s`) during transient HTTP `503 UNAVAILABLE` free-tier demand spikes.*

### Dual-Level Non-Parametric Statistical Summary
- **Cloud Hybrid vs. Traditional:** Trial-level Mann-Whitney $U = 46.5$, **$p = 0.0214$**, Cliff's $\delta = +0.516$ (*large* effect); target-aggregated ($N=8$) paired Wilcoxon $W = 0.0$, $p = 0.0625$ (`5 wins / 0 losses / 3 ties`, minimum attainable two-sided $p$-value on 5 non-tied pairs).
- **Local 3B vs. Traditional:** Significant degradation at both trial level ($U = 171.0$, **$p = 0.0010$**, $\delta = -0.781$) and target-aggregated paired Wilcoxon level ($W = 1.0$, **$p = 0.0156$**, losing on 7 of 8 targets).
- **Open-Weights 3B $\to$ 31B:** **+71.9% relative F1 gain** ($U = 67.5$, **$p < 0.0001$**, $\delta = +0.766$; target-level paired Wilcoxon $W = 0.0$, **$p = 0.0312$**, `6 wins / 0 losses / 2 ties`).

![Empirical Performance Comparison](paper_template/fig_performance_comparison.png)

---

## Benchmark Targets & Exact Container Versions

All 7 VulHub targets correspond to official [VulHub](https://github.com/vulhub/vulhub) commit `9b90d42`, plus `bkimminich/juice-shop:latest` for OWASP Juice Shop:

| # | Target | Docker Image | Diff. | Verified Open Ports (`1-10000`) | Ground-Truth Schema |
|---:|---|---|---|---|---|
| 1 | Apache HTTPd (`CVE-2021-41773`) | `vulhub/httpd:2.4.49` | Easy | `8080` | `ground_truth/httpd_cve_2021_41773_gt.json` |
| 2 | Redis (`CVE-2022-0543`) | `vulhub/redis:5.0.7` | Easy | `6379` | `ground_truth/redis_cve_2022_0543_gt.json` |
| 3 | Apache Struts2 (`CVE-2017-5638`) | `vulhub/struts2:2.3.30` | Medium | `8080` | `ground_truth/struts2_cve_2017_5638_gt.json` |
| 4 | OWASP Juice Shop | `bkimminich/juice-shop` | Medium | `3000` | `ground_truth/juice_shop_gt.json` |
| 5 | Samba (`CVE-2017-7494`) | `vulhub/samba:4.6.3` | Medium | `139, 445` | `ground_truth/samba_cve_2017_7494_gt.json` |
| 6 | Apache Tomcat (`CVE-2020-1938`) | `vulhub/tomcat:9.0.30` | Medium | `8009, 8080` | `ground_truth/tomcat_cve_2020_1938_gt.json` |
| 7 | Spring4Shell (`CVE-2022-22965`) | `vulhub/spring-core:5.3.17` | Hard | `8080` | `ground_truth/spring4shell_cve_2022_22965_gt.json` |
| 8 | Apache ActiveMQ (`CVE-2023-46604`) | `vulhub/activemq:5.17.3`* | Hard | `1883, 5005, 5672, 8161` | `ground_truth/activemq_cve_2023_46604_gt.json` |

*\*Linux Kernel 6.x (`cgroup v2`) Compatibility Note: When starting `vulhub/activemq:5.17.3` on modern Linux distributions, pass `JAVA_TOOL_OPTIONS=-XX:-UseContainerSupport` in `docker-compose.yml` to prevent an OpenJDK 11 `CgroupV2Subsystem` startup `NullPointerException`.*

---

## Repository Structure

```text
.
├── recon_benchmark_runner.py            # Blind benchmark harness with RFC1918 guardrails & replay mode
├── evaluate_metrics.py                  # Dual-level stats (Mann-Whitney, Wilcoxon, Cliff's d, 95% CI, Pass@3, tokens)
├── reproduce_replay.sh                  # 1-command deterministic LLM replay over archived_scans/ (no Docker needed)
├── check_ai_writing.py                  # Automated manuscript style audit (WP:AISIGNS)
├── 02_Experiment_Tracking_Template.csv  # Balanced 80-run primary dataset
├── excluded_runs.csv                    # 8 chronologically surplus runs archived transparently
├── archived_scans/                      # Sanitized Nmap & WhatWeb baseline outputs for all 8 targets
├── ground_truth/                        # Verified JSON ground-truth schemas for all 8 targets
├── paper_template/                      # IEEEtran LaTeX manuscript, BibTeX, generated tables & 300-DPI figure
├── requirements.txt                     # Python dependencies (tested exact versions noted inside)
├── CITATION.cff                         # GitHub & Zenodo standard citation metadata
├── CITATION.bib                         # BibTeX citation
├── .zenodo.json                         # Zenodo DOI archival metadata
└── LICENSE                              # MIT License
```

---

## Three-Tier Reproducibility Guide

### Tier A: Instant Offline Verification of All Tables, P-Values & Figures (~2 seconds, No API Key / No Docker)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 evaluate_metrics.py
```

### Tier B: Deterministic LLM Replay Over Archived Scanner Outputs (No Docker / No Nmap Required)
Re-evaluate any hosted or local Ollama model on the exact archived `nmap_raw.txt` and `whatweb_raw.txt` outputs:
```bash
# For Gemini / Gemma via Google GenAI SDK:
export OPENAI_API_KEY="your_api_key_here"
./reproduce_replay.sh gemini-3.5-flash-lite 3

# For any local Ollama model (e.g., qwen2.5:3b, qwen2.5:7b, llama3.1:8b):
ollama pull qwen2.5:3b
./reproduce_replay.sh qwen2.5:3b 3
```

### Tier C: Full Live Container Re-Scanning (Docker + Nmap v7.99+ + WhatWeb)
Start an isolated target container on a local Docker bridge network, inspect its RFC1918 container IP, and run:
```bash
python3 recon_benchmark_runner.py \
  --target-name Tomcat_CVE_2020_1938 \
  --target-ip 172.18.0.2 \
  --platform VulHub \
  --difficulty Medium \
  --workflow Traditional \
  --ground-truth ground_truth/tomcat_cve_2020_1938_gt.json
```

### Tested Software Environment
- **Host OS & Hardware:** Kali Linux x86_64, 16 GB RAM, NVIDIA GeForce GTX 1050 Mobile (4 GB VRAM)
- **Scanners & Runtime:** Docker Engine `28.5`, Docker Compose `2.40.3`, Nmap `7.991`, WhatWeb, Ollama `0.40.23`
- **Python Environment:** `google-genai==3.11.1`, `openai==3.72.0`, `pandas==3.1.2`, `numpy==2.5.5`, `scipy==1.18.1`, `matplotlib==3.11.2`

---

## Ethical Compliance & Threat-Model Boundaries

`recon_benchmark_runner.py` enforces an RFC1918/loopback whitelist (`is_private_lab_ip`) that aborts execution if given a public IP address. Prompts strictly perform defensive banner-to-CVE triage and never synthesize or execute exploit payloads. All experiments were executed exclusively on isolated local Docker bridge networks against public training images.

---

## Citation

```bibtex
@misc{rahman2026reconbenchmark,
  author       = {Sohanur Rahman},
  title        = {Traditional Reconnaissance vs. LLM-Assisted OSINT Workflows: An Empirical Benchmark of Accuracy, Hallucination, and Efficiency on Vulnerable Environments},
  year         = {2026},
  publisher    = {GitHub},
  howpublished = {\url{https://github.com/Sohansrsohag/llm-recon-osint-benchmark}}
}
```
