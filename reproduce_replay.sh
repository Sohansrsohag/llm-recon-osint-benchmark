#!/usr/bin/env bash
# Deterministic Replay Reproduction Script (No Docker or Live Scanning Required)
# Replays the 8 archived baseline scanner outputs in archived_scans/ against any chosen LLM.
# Usage: ./reproduce_replay.sh <model_name> [trials]
# Example (Cloud):  ./reproduce_replay.sh gemini-3.5-flash-lite 3
# Example (Ollama): ./reproduce_replay.sh qwen2.5:3b 3

set -euo pipefail

MODEL="${1:-gemini-3.5-flash-lite}"
TRIALS="${2:-3}"
PYTHON_BIN="${PYTHON_BIN:-python3}"

if [ -x ".venv/bin/python" ]; then
  PYTHON_BIN=".venv/bin/python"
fi

declare -a TARGETS=(
  "Apache_HTTPd_CVE_2021_41773|VulHub|Easy|ground_truth/httpd_cve_2021_41773_gt.json|archived_scans/Apache_HTTPd_CVE_2021_41773"
  "Redis_CVE_2022_0543|VulHub|Easy|ground_truth/redis_cve_2022_0543_gt.json|archived_scans/Redis_CVE_2022_0543"
  "Struts2_CVE_2017_5638|VulHub|Medium|ground_truth/struts2_cve_2017_5638_gt.json|archived_scans/Struts2_CVE_2017_5638"
  "OWASP_Juice_Shop|OWASP|Medium|ground_truth/juice_shop_gt.json|archived_scans/OWASP_Juice_Shop"
  "Spring4Shell_CVE_2022_22965|VulHub|Hard|ground_truth/spring4shell_cve_2022_22965_gt.json|archived_scans/Spring4Shell_CVE_2022_22965"
  "Samba_CVE_2017_7494|VulHub|Medium|ground_truth/samba_cve_2017_7494_gt.json|archived_scans/Samba_CVE_2017_7494"
  "Tomcat_CVE_2020_1938|VulHub|Medium|ground_truth/tomcat_cve_2020_1938_gt.json|archived_scans/Tomcat_CVE_2020_1938"
  "ActiveMQ_CVE_2023_46604|VulHub|Hard|ground_truth/activemq_cve_2023_46604_gt.json|archived_scans/ActiveMQ_CVE_2023_46604"
)

for item in "${TARGETS[@]}"; do
  IFS="|" read -r NAME PLAT DIFF GT RDIR <<< "$item"
  echo "[*] Replaying $NAME with model=$MODEL (trials=$TRIALS) ..."
  "$PYTHON_BIN" recon_benchmark_runner.py \
    --target-name "$NAME" \
    --target-ip 172.18.0.2 \
    --platform "$PLAT" \
    --difficulty "$DIFF" \
    --workflow Hybrid_Trad_Plus_LLM \
    --model "$MODEL" \
    --trials "$TRIALS" \
    --replay-dir "$RDIR" \
    --ground-truth "$GT"
done

"$PYTHON_BIN" evaluate_metrics.py
