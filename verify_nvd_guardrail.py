#!/usr/bin/env python3
"""
Deterministic NIST NVD 2.0 & Scanner-Evidence Verification Guardrail.

Operates strictly WITHOUT ground-truth access during filtering:
  G1 (JSON Recovery): Recovers intact discovered_services and complete CVE tokens
                      when an LLM hits max_tokens inside a repetition loop.
  G2 (Port Grounding): Retains a predicted TCP port only if '<port>/tcp open'
                       is present in the target's raw Nmap output.
  G3 (CVE Syntax):     Drops malformed/placeholder identifiers (e.g., 'OWASP Top 10',
                       'CVE-XXXX-YYYY') that fail '^CVE-\\d{4}-\\d{4,7}$'.
  G4 (NVD CPE & Version Check): Queries official NIST NVD REST API 2.0 metadata
                       (cached locally in nvd_cache.json for offline reproducibility)
                       and retains a CVE only if its NVD CPE vendor/product matches
                       confirmed (non-'?') scanner banner text and, when an explicit
                       product version is disclosed in the banner, falls within NVD's
                       affected version range.

After blind filtering, evaluates pre- vs. post-guardrail Precision, Recall, F1,
Pass@3, and Hallucination Count against ground_truth/*.json across the balanced
benchmark dataset and exports paper_template/guardrail_table.tex.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from evaluate_metrics import select_balanced, sort_models, esc


CVE_REGEX = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
CVE_FIND_REGEX = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

# Canonical product-alias mapping between NVD CPE product slugs and scanner banner tokens
PRODUCT_ALIASES: dict[str, list[str]] = {
    "http_server": ["apache httpd", "apache/2."],
    "struts": ["struts2", "struts"],
    "tomcat": ["apache tomcat", "tomcat"],
    "activemq": ["activemq"],
    "redis": ["redis"],
    "postgresql": ["postgresql", "postgres"],
    "samba": ["samba", "smbd"],
    "libssh": ["libssh"],
    "supervisor": ["supervisor", "supervisord", "medusa"],
    "jetty": ["jetty"],
    "spring_framework": ["spring framework", "spring-core"],
    "log4j": ["log4j"],
}

# Patterns to extract explicit (canonical_cpe_product, version_lo, version_hi) from confirmed scanner banners
BANNER_VERSION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("http_server", re.compile(r"Apache(?:\s+httpd|/)\s*(\d+\.\d+\.\d+)(?:\s*-\s*(\d+\.\d+\.\d+))?", re.I)),
    ("redis", re.compile(r"Redis(?:\s+kv\s+store|\s+server)?\s+v?(\d+\.\d+\.\d+)(?:\s*-\s*(\d+\.\d+\.\d+))?", re.I)),
    ("samba", re.compile(r"Samba(?:\s+smbd)?\s+(\d+\.\d+\.\d+)(?:\s*-\s*(\d+\.\d+\.\d+))?", re.I)),
    ("tomcat", re.compile(r"Apache\s+Tomcat[/\s]+(\d+\.\d+\.\d+)(?:\s*-\s*(\d+\.\d+\.\d+))?", re.I)),
    ("postgresql", re.compile(r"PostgreSQL(?:\s+DB)?\s+(\d+\.\d+(?:\.\d+)?)(?:\s*-\s*(\d+\.\d+(?:\.\d+)?))?", re.I)),
    ("libssh", re.compile(r"libssh[_/\s-]+(\d+\.\d+(?:\.\d+)?)(?:\s*-\s*(\d+\.\d+(?:\.\d+)?))?", re.I)),
    ("supervisor", re.compile(r"Supervisor(?:d)?[/\s]+(\d+\.\d+(?:\.\d+)?)(?:\s*-\s*(\d+\.\d+(?:\.\d+)?))?", re.I)),
    ("jetty", re.compile(r"Jetty[\s(/]+(\d+\.\d+\.\d+)(?:\s*-\s*(\d+\.\d+\.\d+))?", re.I)),
    ("struts", re.compile(r"Struts(?:\s*2)?[/\s]+(\d+\.\d+\.\d+)(?:\s*-\s*(\d+\.\d+\.\d+))?", re.I)),
    ("activemq", re.compile(r"ActiveMQ[/\s]+(\d+\.\d+\.\d+)(?:\s*-\s*(\d+\.\d+\.\d+))?", re.I)),
]

TARGET_TO_GT: dict[str, str] = {
    "Apache_HTTPd_CVE_2021_41773": "httpd_cve_2021_41773_gt.json",
    "Redis_CVE_2022_0543": "redis_cve_2022_0543_gt.json",
    "Struts2_CVE_2017_5638": "struts2_cve_2017_5638_gt.json",
    "OWASP_Juice_Shop": "juice_shop_gt.json",
    "Spring4Shell_CVE_2022_22965": "spring4shell_cve_2022_22965_gt.json",
    "Samba_CVE_2017_7494": "samba_cve_2017_7494_gt.json",
    "Tomcat_CVE_2020_1938": "tomcat_cve_2020_1938_gt.json",
    "ActiveMQ_CVE_2023_46604": "activemq_cve_2023_46604_gt.json",
    "Postgres_CVE_2019_9193": "postgres_cve_2019_9193_gt.json",
    "LibSSH_CVE_2018_10933": "libssh_cve_2018_10933_gt.json",
    "Supervisor_CVE_2017_11610": "supervisor_cve_2017_11610_gt.json",
    "Jetty_CVE_2021_28164": "jetty_cve_2021_28164_gt.json",
}


def parse_ver(v: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", v)
    return tuple(int(x) for x in nums[:4]) if nums else ()


def _pad_ver(a: tuple[int, ...], b: tuple[int, ...]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    ln = max(len(a), len(b))
    return a + (0,) * (ln - len(a)), b + (0,) * (ln - len(b))


def version_in_range(ver: str | tuple[str, str], rule: dict[str, Any]) -> bool:
    """Check whether a point version or banner range [lo, hi] overlaps a NIST NVD CPE rule."""
    if isinstance(ver, tuple):
        lo_s, hi_s = ver
    else:
        lo_s, hi_s = ver, ver
    lo = parse_ver(lo_s)
    hi = parse_ver(hi_s) or lo
    if not lo:
        return True

    exact = rule.get("exact")
    if exact and exact not in ("*", "-"):
        ev = parse_ver(exact)
        if ev:
            lo_p, ev_p = _pad_ver(lo, ev)
            hi_p, _ = _pad_ver(hi, ev)
            return lo_p <= ev_p <= hi_p

    for key, op in [
        ("start_inc", ">="),
        ("start_exc", ">"),
        ("end_inc", "<="),
        ("end_exc", "<"),
    ]:
        b = rule.get(key)
        if b:
            bv = parse_ver(b)
            if not bv:
                continue
            # Interval [lo, hi] overlaps rule bound iff:
            # lower bound of rule <= hi (strictly < for start_exc) and upper bound >= lo (strictly > for end_exc)
            hi_p, bv_p = _pad_ver(hi, bv)
            lo_p, _ = _pad_ver(lo, bv)
            if op == ">=" and not (hi_p >= bv_p):
                return False
            if op == ">" and not (hi_p > bv_p):
                return False
            if op == "<=" and not (lo_p <= bv_p):
                return False
            if op == "<" and not (lo_p < bv_p):
                return False
    return True


def fetch_nvd_cve(cve_id: str) -> dict[str, Any]:
    """Fetch official NIST NVD 2.0 record and extract compact CPE product/version rules."""
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    req = urllib.request.Request(url, headers={"User-Agent": "llm-recon-osint-benchmark/1.0"})
    with urllib.request.urlopen(req, timeout=25) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return {"exists": False, "cpe_rules": [], "description": ""}
    cve_obj = vulns[0].get("cve", {})
    descs = cve_obj.get("descriptions", [])
    en_desc = next((d["value"] for d in descs if d.get("lang") == "en"), "")
    cpe_rules: list[dict[str, Any]] = []

    def walk_nodes(nodes: list[dict[str, Any]]) -> None:
        for node in nodes:
            for cm in node.get("cpeMatch", []):
                if not cm.get("vulnerable", True):
                    continue
                crit = cm.get("criteria", "")
                parts = crit.split(":")
                if len(parts) >= 6:
                    cpe_rules.append(
                        {
                            "part": parts[2],  # 'a' application, 'o' OS, 'h' hardware
                            "vendor": parts[3].lower(),
                            "product": parts[4].lower(),
                            "exact": parts[5],
                            "start_inc": cm.get("versionStartIncluding"),
                            "start_exc": cm.get("versionStartExcluding"),
                            "end_inc": cm.get("versionEndIncluding"),
                            "end_exc": cm.get("versionEndExcluding"),
                        }
                    )
            walk_nodes(node.get("children", []))

    for cfg in cve_obj.get("configurations", []):
        walk_nodes(cfg.get("nodes", []))

    return {"exists": True, "cpe_rules": cpe_rules, "description": en_desc[:300]}


def build_confirmed_scanner_evidence(
    nmap_raw: str, whatweb_raw: str
) -> tuple[set[int], str, dict[str, tuple[str, str]]]:
    """Extract open TCP ports, confirmed banner text (filtering '?' and HTTP-contradicted guesses), and versions."""
    open_ports: set[int] = set()
    port_records: list[tuple[int, str, str, bool]] = []
    script_lines: list[str] = []
    http_confirmed_ports: set[int] = set()
    port_line_re = re.compile(r"^(\d+)/tcp\s+open\s+(\S+)\s*(.*)$")

    current_port: int | None = None
    for line in nmap_raw.splitlines():
        s = line.strip()
        m = port_line_re.match(s)
        if m:
            current_port = int(m.group(1))
            svc = m.group(2)
            banner = m.group(3)
            open_ports.add(current_port)
            port_records.append((current_port, svc, banner, False))
        elif s.startswith("|"):
            script_lines.append(s)
            if current_port is not None and (s.startswith("|_http-") or s.startswith("| http-")):
                http_confirmed_ports.add(current_port)

    if whatweb_raw and not whatweb_raw.strip().startswith("ERROR Opening:"):
        for wm in re.finditer(r"https?://[^:\s/]+:(\d+)", whatweb_raw):
            http_confirmed_ports.add(int(wm.group(1)))

    confirmed_lines: list[str] = []
    for port_num, svc, banner, _ in port_records:
        # Filter uncertain '?' Nmap guesses and non-HTTP service misidentifications contradicted by HTTP probes
        http_contradiction = port_num in http_confirmed_ports and not (
            "http" in svc.lower() or "ssl" in svc.lower()
        )
        if svc.endswith("?") or http_contradiction:
            if banner.strip() and not http_contradiction:
                confirmed_lines.append(banner)
        else:
            confirmed_lines.append(f"{svc} {banner}")

    confirmed_lines.extend(script_lines)
    if whatweb_raw and not whatweb_raw.strip().startswith("ERROR Opening:"):
        confirmed_lines.append(whatweb_raw)

    evidence_text = "\n".join(confirmed_lines).lower()
    detected_versions: dict[str, tuple[str, str]] = {}
    full_confirmed = "\n".join(confirmed_lines)
    for prod_key, pat in BANNER_VERSION_PATTERNS:
        vm = pat.search(full_confirmed)
        if vm:
            lo = vm.group(1)
            hi = vm.group(2) or lo
            detected_versions[prod_key] = (lo, hi)

    return open_ports, evidence_text, detected_versions


def parse_or_recover_llm_output(raw_text: str) -> tuple[set[int], list[str], bool]:
    """Parse JSON normally, or apply G1 recovery on truncated JSON outputs."""
    cleaned = raw_text.strip()
    cleaned = re.sub(r"<think>.*?</think>", "", cleaned, flags=re.DOTALL).strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)

    try:
        obj = json.loads(cleaned)
        ports = {
            int(s["port"])
            for s in obj.get("discovered_services", [])
            if isinstance(s, dict) and str(s.get("port", "")).isdigit()
        }
        cves = [
            str(c.get("cve_id", "")).strip()
            for c in obj.get("candidate_cves", [])
            if isinstance(c, dict) and str(c.get("cve_id", "")).strip()
        ]
        return ports, cves, True
    except Exception:
        # G1: Recover intact port objects and complete CVE tokens from truncated JSON
        ports = {int(p) for p in re.findall(r'"port"\s*:\s*(\d+)', cleaned)}
        # Drop the very last CVE token if the string ends mid-CVE
        tail_trimmed = re.sub(r'"cve_id"\s*:\s*"CVE-[0-9-]*$', "", cleaned)
        cves = sorted(set(m.upper() for m in CVE_FIND_REGEX.findall(tail_trimmed)))
        return ports, cves, False


def verify_cve_against_nvd(
    cve_id: str,
    evidence_text: str,
    detected_versions: dict[str, tuple[str, str]],
    nvd_entry: dict[str, Any],
) -> bool:
    """G3 + G4: Verify CVE syntax, NVD existence, confirmed product presence, and version range."""
    if not CVE_REGEX.match(cve_id):
        return False
    if not nvd_entry.get("exists", False):
        return False

    rules = nvd_entry.get("cpe_rules", [])
    # Prefer application ('a') CPE rules over OS ('o') bundling rules when available
    app_rules = [r for r in rules if r.get("part") == "a"]
    check_rules = app_rules if app_rules else rules

    if not check_rules:
        # Fallback for NVD entries still awaiting CPE configuration assignment: check description product
        desc = nvd_entry.get("description", "").lower()
        for prod, aliases in PRODUCT_ALIASES.items():
            if any(a in desc for a in aliases) and any(a in evidence_text for a in aliases):
                return True
        return False

    # Group CPE rules by product
    by_product: dict[str, list[dict[str, Any]]] = {}
    for r in check_rules:
        by_product.setdefault(r["product"], []).append(r)

    for prod, prules in by_product.items():
        aliases = PRODUCT_ALIASES.get(prod, [prod.replace("_", " ")])
        # Product must be corroborated in confirmed scanner evidence
        if not any(alias in evidence_text for alias in aliases):
            continue
        # If confirmed banner discloses a version for this product, require NVD range match
        if prod in detected_versions:
            obs_ver = detected_versions[prod]
            if any(version_in_range(obs_ver, pr) for pr in prules):
                return True
        else:
            # Product confirmed in banner, version hidden (e.g., ActiveMQRealm or Struts2 Showcase)
            return True

    return False


def score_predictions(pred_ports: set[int], pred_cves: set[str], gt: dict[str, Any]) -> tuple[int, int, int, float, float, float]:
    gt_items = {f"PORT:{int(p)}" for p in gt.get("open_ports", [])} | {
        c.upper() for c in gt.get("valid_cves", [])
    }
    pred_items = {f"PORT:{int(p)}" for p in pred_ports} | {c.upper() for c in pred_cves}
    tp = len(gt_items & pred_items)
    fp = len(pred_items - gt_items)
    fn = len(gt_items - pred_items)
    p = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    r = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * p * r / (p + r)) if (p + r) > 0 else 0.0
    return tp, fp, fn, p, r, f1


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    csv_path = base_dir / "benchmark_results.csv"
    cache_path = base_dir / "nvd_cache.json"

    df = pd.read_csv(csv_path)
    evaluated = df.dropna(subset=["True_Positives", "False_Positives", "False_Negatives"]).copy()
    balanced, _ = select_balanced(evaluated, k=3)
    llm_rows = balanced[balanced["Workflow_Type"] == "Hybrid_Trad_Plus_LLM"].copy()

    nvd_cache: dict[str, Any] = {}
    if cache_path.exists():
        nvd_cache = json.loads(cache_path.read_text(encoding="utf-8"))

    # First pass: collect all syntactically valid CVEs across balanced runs & populate NVD cache
    needed_cves: set[str] = set()
    trial_blobs: list[dict[str, Any]] = []

    for _, row in llm_rows.iterrows():
        tname = row["Target_Name"]
        notes = str(row["Notes"])
        bdir = re.search(r"dir=([^;]+)", notes).group(1)
        trial = int(re.search(r"trial=(\d+)", notes).group(1))
        model_short = row["Model_or_Tool"].replace("Trad+", "")

        exp_dir = base_dir / "experiment_results" / bdir
        arch_dir = base_dir / "archived_scans" / tname
        scan_dir = arch_dir if arch_dir.exists() else exp_dir

        nmap_raw = (scan_dir / "nmap_raw.txt").read_text(encoding="utf-8", errors="ignore")
        whatweb_raw = (scan_dir / "whatweb_raw.txt").read_text(encoding="utf-8", errors="ignore")
        json_path = exp_dir / f"Hybrid_Trad_Plus_LLM_{model_short}_trial{trial}.json"
        raw_llm = json_path.read_text(encoding="utf-8", errors="ignore")

        ports, cves, was_valid_json = parse_or_recover_llm_output(raw_llm)
        for c in cves:
            if CVE_REGEX.match(c):
                needed_cves.add(c.upper())

        trial_blobs.append(
            {
                "model": row["Model_or_Tool"],
                "target": tname,
                "trial": trial,
                "pre_p": float(row["Precision"]),
                "pre_r": float(row["Recall"]),
                "pre_f1": float(row["F1_Score"]),
                "pre_h": float(row["Hallucination_Count"]),
                "nmap_raw": nmap_raw,
                "whatweb_raw": whatweb_raw,
                "ports": ports,
                "cves": cves,
                "was_valid_json": was_valid_json,
            }
        )

    missing_cves = sorted(c for c in needed_cves if c not in nvd_cache)
    if missing_cves:
        print(f"[*] Fetching {len(missing_cves)} CVE records from official NIST NVD 2.0 API ...")
        for i, cid in enumerate(missing_cves, 1):
            try:
                nvd_cache[cid] = fetch_nvd_cve(cid)
                status = "FOUND" if nvd_cache[cid]["exists"] else "NOT_IN_NVD"
                print(f"  [{i}/{len(missing_cves)}] {cid} -> {status} ({len(nvd_cache[cid]['cpe_rules'])} CPE rules)")
            except urllib.error.HTTPError as exc:
                print(f"  [!] HTTP {exc.code} on {cid}, sleeping 8s and retrying ...")
                time.sleep(8)
                nvd_cache[cid] = fetch_nvd_cve(cid)
            cache_path.write_text(json.dumps(nvd_cache, indent=2, sort_keys=True), encoding="utf-8")
            if i < len(missing_cves):
                time.sleep(6.2)  # Respect public NIST NVD rate limit (5 requests / 30s without key)

    # Second pass: apply blind guardrail & score against ground truth
    gt_map = {
        t: json.loads((base_dir / "ground_truth" / fn).read_text(encoding="utf-8"))
        for t, fn in TARGET_TO_GT.items()
        if (base_dir / "ground_truth" / fn).exists()
    }

    results = []
    for b in trial_blobs:
        open_ports, evidence_text, detected_versions = build_confirmed_scanner_evidence(
            b["nmap_raw"], b["whatweb_raw"]
        )
        kept_ports = {p for p in b["ports"] if p in open_ports}
        kept_cves = {
            c.upper()
            for c in b["cves"]
            if CVE_REGEX.match(c)
            and verify_cve_against_nvd(c.upper(), evidence_text, detected_versions, nvd_cache.get(c.upper(), {}))
        }
        _, fp, _, post_p, post_r, post_f1 = score_predictions(kept_ports, kept_cves, gt_map[b["target"]])
        results.append(
            {
                "Model_or_Tool": b["model"],
                "Target_Name": b["target"],
                "Pre_P": b["pre_p"],
                "Post_P": post_p,
                "Pre_R": b["pre_r"],
                "Post_R": post_r,
                "Pre_F1": b["pre_f1"],
                "Post_F1": post_f1,
                "Pre_H": b["pre_h"],
                "Post_H": float(fp),
                "Post_Exact": int(post_f1 >= 0.999),
                "Pre_Exact": int(b["pre_f1"] >= 0.999),
            }
        )

    res_df = pd.DataFrame(results)
    models = sort_models(list(res_df["Model_or_Tool"].unique()))

    print("\n=== Pre- vs. Post-NVD Verification Guardrail Summary ===")
    tex_rows = []
    for mk in models:
        sub = res_df[res_df["Model_or_Tool"] == mk]
        n = len(sub)
        pre_f1, post_f1 = sub["Pre_F1"].mean(), sub["Post_F1"].mean()
        pre_p, post_p = sub["Pre_P"].mean(), sub["Post_P"].mean()
        pre_h, post_h = sub["Pre_H"].mean(), sub["Post_H"].mean()
        h_red = 100.0 * (1.0 - post_h / pre_h) if pre_h > 0 else 0.0
        pre_pass3 = sub.groupby("Target_Name")["Pre_Exact"].max().mean() * 100.0
        post_pass3 = sub.groupby("Target_Name")["Post_Exact"].max().mean() * 100.0
        print(
            f"  {mk:28s} (N={n}): "
            f"Precision {pre_p:.3f} -> {post_p:.3f} | "
            f"F1 {pre_f1:.3f} -> {post_f1:.3f} ({post_f1 - pre_f1:+.3f}) | "
            f"Halluc/run {pre_h:.2f} -> {post_h:.2f} (-{h_red:.1f}%) | "
            f"Pass@3 {pre_pass3:.1f}% -> {post_pass3:.1f}%"
        )
        tex_rows.append(
            f"{esc(mk)} & {n} & {pre_p:.3f} $\\to$ \\textbf{{{post_p:.3f}}} & "
            f"{pre_f1:.3f} $\\to$ \\textbf{{{post_f1:.3f}}} & "
            f"{pre_h:.2f} $\\to$ \\textbf{{{post_h:.2f}}} ($-{h_red:.0f}\\%$) & "
            f"{pre_pass3:.1f}\\% $\\to$ \\textbf{{{post_pass3:.1f}\\%}} \\\\"
        )

    guardrail_tex = (
        "\\begin{table*}[t]\n"
        "\\centering\n"
        "\\caption{Impact of Deterministic NIST NVD 2.0 \\& Port-Evidence Verification Guardrail (Pre $\\to$ Post Guardrail)}\n"
        "\\label{tab:nvd_guardrail}\n"
        "\\resizebox{0.94\\textwidth}{!}{%\n"
        "\\begin{tabular}{lccccc}\n"
        "\\toprule\n"
        "\\textbf{Hybrid Model Tier} & \\textbf{N} & \\textbf{Mean Precision} & "
        "\\textbf{Mean F1-Score} & \\textbf{Avg Halluc. / Run} & \\textbf{Exact-Match Pass@3} \\\\\n"
        "\\midrule\n"
        + "\n".join(tex_rows)
        + "\n\\bottomrule\n\\end{tabular}%\n}\n\\end{table*}\n"
    )
    out_path = base_dir / "paper_template" / "guardrail_table.tex"
    out_path.write_text(guardrail_tex, encoding="utf-8")
    print(f"[+] Saved NVD Guardrail LaTeX table to {out_path}")


if __name__ == "__main__":
    main()
