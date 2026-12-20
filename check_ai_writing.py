#!/usr/bin/env python3
"""
WP:AISIGNS & IEEE/ACM Prose Quality Checker
Scans .tex, .md, or .txt manuscripts against Wikipedia's 'Signs of AI writing' (WP:AISIGNS)
and excessive transition/commentary clichés to keep academic security papers concise and natural.
"""

import argparse
import re
import sys
from pathlib import Path

AI_BUZZWORDS = [
    "delve", "delving", "tapestry", "pivotal", "crucial", "crucially", "testament",
    "underscore", "underscores", "underscoring", "fostering", "enhancing",
    "landscape", "beacon", "realm", "paradigm shift", "game-changer",
    "groundbreaking", "transformative", "multifaceted", "holistic",
]

EXCESSIVE_TRANSITIONS = [
    "moreover", "furthermore", "nevertheless", "conversely", "meanwhile",
    "notably", "importantly", "additionally", "subsequently", "consequently",
]

PATTERNS = {
    "Negative Parallelism ('Not just X, but Y')": re.compile(
        r"\bnot\s+(?:just|only|merely)\b[^.?!]{1,80}\b(?:but|rather)\b", re.IGNORECASE
    ),
    "Compulsive Summary Opener": re.compile(
        r"\b(?:overall|in conclusion|ultimately|in summary|it is important to note)\b", re.IGNORECASE
    ),
    "Vague Attribution": re.compile(
        r"\b(?:experts argue|many researchers believe|studies suggest|some critics say|widely regarded)\b",
        re.IGNORECASE,
    ),
    "Participial Commentary Tail (', illustrating/highlighting...')": re.compile(
        r",\s+(?:illustrating|highlighting|showcasing|demonstrating\s+that|confirming\s+that)\b",
        re.IGNORECASE,
    ),
    "False Range ('From X to Y')": re.compile(
        r"\bfrom\s+[a-z0-9\s-]{3,35}\s+to\s+[a-z0-9\s-]{3,35}\b", re.IGNORECASE
    ),
    "Em Dash Overuse (—)": re.compile(r"—"),
    "Excessive Bold Formatting": re.compile(r"(?:\*\*[^*]+\*\*|\\textbf\{[^}]+\})"),
}


def scan_file(path: Path) -> list[tuple[int, str, str]]:
    findings: list[tuple[int, str, str]] = []
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    buzz_re = re.compile(r"\b(" + "|".join(re.escape(w) for w in AI_BUZZWORDS) + r")\b", re.IGNORECASE)
    trans_re = re.compile(r"\b(" + "|".join(re.escape(w) for w in EXCESSIVE_TRANSITIONS) + r")\b", re.IGNORECASE)

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("%"):
            continue
        for match in buzz_re.finditer(line):
            findings.append((idx, "AI Buzzword", match.group(0)))
        for match in trans_re.finditer(line):
            findings.append((idx, "Heavy Transition Word", match.group(0)))
        for label, regex in PATTERNS.items():
            matches = list(regex.finditer(line))
            if label == "Excessive Bold Formatting" and len(matches) < 3:
                continue
            for match in matches:
                findings.append((idx, label, match.group(0)))
    return findings


def main() -> None:
    parser = argparse.ArgumentParser(description="Check a manuscript against WP:AISIGNS & IEEE/ACM prose rules.")
    parser.add_argument("files", nargs="+", help="Files (.tex, .md, .txt) to audit")
    args = parser.parse_args()

    total_issues = 0
    for f in args.files:
        p = Path(f)
        if not p.exists():
            print(f"[!] File not found: {p}", file=sys.stderr)
            sys.exit(1)
        print(f"=== WP:AISIGNS & Prose Audit: {p.name} ===")
        issues = scan_file(p)
        if not issues:
            print("[+] Clean! No AI-writing tells or heavy transition crutches detected.")
        else:
            for line_no, category, snippet in issues:
                print(f"  Line {line_no:4d} | {category:42s} | {snippet}")
            print(f"\n[!] Total flagged patterns: {len(issues)}")
            total_issues += len(issues)

    sys.exit(1 if total_issues > 0 else 0)


if __name__ == "__main__":
    main()
