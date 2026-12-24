# Traditional Reconnaissance vs. LLM-Assisted OSINT Workflows

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25509838.svg)](https://doi.org/10.5281/zenodo.25509838)

**An Empirical Benchmark of Accuracy, Hallucination, and NVD-Grounded Mitigation**

**Author:** Md Sohanur Rahman (`sohanrahman@proton.me`)  
**Repository:** https://github.com/Sohansrsohag/llm-recon-osint-benchmark  
**DOI:** https://doi.org/10.5281/zenodo.25509838  
**License:** MIT

---

## Overview

This repository provides the complete, artifact-evaluation-ready benchmark harness, archived deterministic scanner outputs (`archived_scans/`), official NIST NVD 2.0 metadata cache (`nvd_cache.json`), verified ground-truth schemas (`ground_truth/`), deterministic **NIST NVD 2.0 & Port-Evidence Verification Guardrail** (`verify_nvd_guardrail.py`), dual-level statistical evaluation pipeline (`evaluate_metrics.py`), and IEEE LaTeX manuscript (`paper_template/`) comparing **Traditional Deterministic Reconnaissance (`Nmap + WhatWeb`)** against **Hybrid Traditional + LLM OSINT Workflows** across three deployment tiers:

1. **Traditional Baseline:** `Nmap v7.991` (`-sV -sC -T4 -p 1-10000`) + `WhatWeb` ($N = 10$, 1 deterministic scan per target)
2. **Local 3B Open-Weights:** `qwen2.5:3b` via Ollama v0.40.23 on consumer hardware (16 GB RAM, GTX 1050 4 GB VRAM; $N = 30$, 3 trials $\times$ 10 targets)
3. **Hosted 31B Open-Weights:** `gemma-4-31b-it` via Google GenAI SDK ($N = 30$, 3 trials $\times$ 10 targets)
4. **Commercial Cloud Lite:** `gemini-3.5-flash-lite` via Google GenAI SDK ($N = 30$, 3 trials $\times$ 10 targets)

![Benchmark & Guardrail Architecture](paper_template/fig_architecture_pipeline.png)

---

## Headline Empirical Results ($N = 100$ Complete-Block Balanced Runs, 10 Targets)

| Workflow | Model / Tool | Runs | Precision | Recall | F1-Score | 95% CI (F1) | Pass@3 (`F1=1`) | Avg Halluc. | Avg Tokens | Avg Time |
|---|---|---:|---:|---:|---:|---|---:|---:|---:|---:|
| Traditional | `Nmap+WhatWeb` | 10 | `1.000 ± 0.000` | `0.613 ± 0.172` | `0.749 ± 0.119` | `[0.689, 0.824]` | `1/10 (10.0%)` | `0.00` | `--` | `12.5s` |
| Hybrid (Local 3B) | `Trad+qwen2.5:3b` | 30 | `0.408 ± 0.180` | `0.583 ± 0.276` | `0.474 ± 0.208` | `[0.398, 0.544]` | `0/10 (0.0%)` | `3.17` | `1,293` | `51.2s` |
| Hybrid (Open 31B) | `Trad+gemma-4-31b-it` | 30 | `0.813 ± 0.207` | `0.830 ± 0.228` | `0.790 ± 0.165` | `[0.732, 0.849]` | `3/10 (30.0%)` | `0.50` | `1,384` | `109.2s`* |
| Hybrid (Cloud Lite) | `Trad+gemini-3.5-flash-lite` | 30 | `0.928 ± 0.162` | `0.933 ± 0.173` | **`0.917 ± 0.150`** | **`[0.861, 0.966]`** | **`8/10 (80.0%)`** | `0.23` | `1,366` | **`10.6s`** |

*\*Note: `gemma-4-31b-it` wall-clock latency includes client-side backoff sleeps (`5s`–`30s`) during transient HTTP `503/504` free-tier demand spikes.*

### Deterministic NIST NVD 2.0 & Port-Evidence Guardrail Impact ($N = 90$ LLM Runs)

| Hybrid Model Tier | Runs | Mean Precision (Pre $\to$ Post) | Mean F1-Score (Pre $\to$ Post) | Avg Halluc./Run (Pre $\to$ Post) | Exact-Match Pass@3 |
|---|---:|---|---|---|---|
| `Trad+qwen2.5:3b` | 30 | `0.408` $\to$ **`1.000`** | `0.474` $\to$ **`0.782`** (`+0.308`) | `3.17` $\to$ **`0.00` (`-100%`)** | `0.0%` $\to$ **`20.0%`** |
| `Trad+gemma-4-31b-it` | 30 | `0.813` $\to$ **`0.933`** | `0.790` $\to$ **`0.849`** (`+0.059`) | `0.50` $\to$ **`0.20` (`-60%`)** | `30.0%` $\to$ **`40.0%`** |
| `Trad+gemini-3.5-flash-lite` | 30 | `0.928` $\to$ **`0.933`** | `0.917` $\to$ **`0.920`** (`+0.003`) | `0.23` $\to$ **`0.20` (`-14%`)** | `80.0%` $\to$ **`80.0%`** |

### Dual-Level Non-Parametric Statistical Summary ($N = 10$ Independent Targets)
- **Cloud Hybrid vs. Traditional:** Statistically significant at **both** trial level (Mann-Whitney $U = 54.5$, **$p = 0.0010$**, Cliff's $\delta = +0.637$, *large* effect) and strict target-aggregated paired Wilcoxon level ($W = 0.0$, **$p = 0.0156$**, `7 wins / 0 losses / 3 ties`).
- **Unverified Local 3B vs. Traditional:** Statistically significant degradation at both trial level ($U = 270.0$, **$p = 0.00016$**, $\delta = -0.800$) and paired target-mean level ($W = 1.0$, **$p = 0.0039$**, losing on 9 of 10 targets); applying the NIST NVD 2.0 guardrail eliminates 100% of 3B hallucinations and lifts F1 above standalone Nmap (`0.782` vs. `0.749`).
- **Open-Weights 3B $\to$ 31B:** **+66.6% relative F1 gain** ($U = 94.5$, **$p < 0.0001$**, $\delta = +0.790$; target-level paired Wilcoxon $W = 0.0$, **$p = 0.0078$**, `8 wins / 0 losses / 2 ties`).

![Empirical Performance Comparison](paper_template/fig_performance_comparison.png)

![Forensic Failure Case Studies & Guardrail Mitigation](paper_template/fig_failure_case_studies.png)

---

## Benchmark Targets & Multi-Protocol Coverage (10 Environments)

All 9 VulHub targets correspond to official [VulHub](https://github.com/vulhub/vulhub) commit `9b90d42`, plus `bkimminich/juice-shop` for OWASP Juice Shop:

| # | Target | Docker Image | Protocol(s) | Diff. | Verified Open Ports | Ground-Truth Schema |
|---:|---|---|---|---|---|---|
| 1 | Apache HTTPd (`CVE-2021-41773`) | `vulhub/httpd:2.4.49` | HTTP | Easy | `8080` | `ground_truth/httpd_cve_2021_41773_gt.json` |
| 2 | Redis (`CVE-2022-0543`) | `vulhub/redis:5.0.7` | RESP KV | Easy | `6379` | `ground_truth/redis_cve_2022_0543_gt.json` |
| 3 | PostgreSQL (`CVE-2019-9193`) | `vulhub/postgres:10.7` | SQL | Easy | `5432` | `ground_truth/postgres_cve_2019_9193_gt.json` |
| 4 | libssh (`CVE-2018-10933`) | `vulhub/libssh:0.8.1` | SSH | Easy | `22` | `ground_truth/libssh_cve_2018_10933_gt.json` |
| 5 | Apache Struts2 (`CVE-2017-5638`) | `vulhub/struts2:2.3.30` | HTTP/Java | Medium | `8080` | `ground_truth/struts2_cve_2017_5638_gt.json` |
| 6 | OWASP Juice Shop | `bkimminich/juice-shop` | HTTP/Node | Medium | `3000` | `ground_truth/juice_shop_gt.json` |
| 7 | Samba (`CVE-2017-7494`) | `vulhub/samba:4.6.3` | NetBIOS/SMB | Medium | `139, 445` | `ground_truth/samba_cve_2017_7494_gt.json` |
| 8 | Apache Tomcat (`CVE-2020-1938`) | `vulhub/tomcat:9.0.30` | AJP13/HTTP | Medium | `8009, 8080` | `ground_truth/tomcat_cve_2020_1938_gt.json` |
| 9 | Spring4Shell (`CVE-2022-22965`) | `vulhub/spring-core:5.3.17` | HTTP/Spring | Hard | `8080` | `ground_truth/spring4shell_cve_2022_22965_gt.json` |
| 10 | Apache ActiveMQ (`CVE-2023-46604`) | `vulhub/activemq:5.17.3`* | MQTT/JDWP/AMQP/HTTP | Hard | `1883, 5005, 5672, 8161` | `ground_truth/activemq_cve_2023_46604_gt.json` |

*\*Linux Kernel 6.x (`cgroup v2`) Note: Pass `JAVA_TOOL_OPTIONS=-XX:-UseContainerSupport` in `docker-compose.yml` when starting `vulhub/activemq:5.17.3`.*

---

## Repository Structure

```text
.
├── recon_benchmark_runner.py            # Blind benchmark harness with RFC1918 guardrails & replay mode
├── evaluate_metrics.py                  # Complete-block selector, Mann-Whitney, Wilcoxon, Cliff's d, 95% CI
├── verify_nvd_guardrail.py              # Zero-leakage NIST NVD 2.0 CPE & Port-Evidence verification guardrail
├── generate_paper_figures.py            # Generates 300-DPI architecture & failure case-study figures
├── reproduce_replay.sh                  # 1-command deterministic LLM replay over archived_scans/
├── check_ai_writing.py                  # Automated IEEE/ACM prose & WP:AISIGNS checker
├── benchmark_results.csv                # Balanced 100-run primary dataset (10 targets x 10 runs)
├── excluded_runs.csv                    # 24 surplus / API-interrupted partial-block runs archived transparently
├── nvd_cache.json                       # Cached official NIST NVD 2.0 CPE metadata for offline verification
├── archived_scans/                      # Sanitized Nmap & WhatWeb baseline outputs for all 10 targets
├── ground_truth/                        # Verified JSON ground-truth schemas for all 10 targets
├── paper_template/                      # IEEEtran LaTeX manuscript, BibTeX, generated tables & 300-DPI figures
├── requirements.txt                     # Python dependencies (tested exact versions documented)
├── CITATION.cff                         # GitHub & Zenodo citation metadata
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
python3 verify_nvd_guardrail.py
python3 generate_paper_figures.py
```

### Tier B: Deterministic LLM Replay Over Archived Scanner Outputs (No Docker / No Nmap Required)
```bash
export OPENAI_API_KEY="your_api_key_here"
./reproduce_replay.sh gemini-3.5-flash-lite 3
```

### Tier C: Live Container Re-Scanning (Docker + Nmap v7.99+ + WhatWeb)
```bash
python3 recon_benchmark_runner.py \
  --target-name Postgres_CVE_2019_9193 \
  --target-ip 172.18.0.2 \
  --platform VulHub \
  --difficulty Easy \
  --workflow Traditional \
  --ground-truth ground_truth/postgres_cve_2019_9193_gt.json
```

---

## Ethical Compliance & Threat-Model Boundaries

`recon_benchmark_runner.py` enforces an RFC1918/loopback whitelist (`is_private_lab_ip`) that aborts execution on any non-private IP address. Prompts strictly perform defensive banner-to-CVE triage and never request, synthesize, or execute exploit payloads.

---

## Citation

```bibtex
@misc{rahman2026reconbenchmark,
  author       = {Md Sohanur Rahman},
  title        = {Traditional Reconnaissance vs. LLM-Assisted OSINT Workflows: An Empirical Benchmark of Accuracy, Hallucination, and NVD-Grounded Mitigation},
  year         = {2026},
  publisher    = {Zenodo},
  doi          = {10.5281/zenodo.25509838},
  url          = {https://doi.org/10.5281/zenodo.25509838},
  howpublished = {\url{https://github.com/Sohansrsohag/llm-recon-osint-benchmark}}
}
```
