#!/usr/bin/env python3
"""
WP:AISIGNS Paper Quality & AI-Writing Pattern Checker
Scans .tex, .md, or .txt manuscripts against Wikipedia's 'Signs of AI writing' (WP:AISIGNS)
to help keep academic papers concise, concrete, and authentic.
"""

import argparse
import re
import sys
from pathlib import Path

AI_BUZZWORDS = [
    "delve", "delving", "tapestry", "pivotal", "crucial", "testament",
    "underscore", "underscores", "underscoring", "fostering", "enhancing",
    "landscape", "beacon", "realm", "paradigm shift", "game-changer",
    "groundbreaking", "transformative", "multifaceted", "holistic",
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
    "False Range ('From X to Y')": re.compile(
        r"\bfrom\s+[a-z0-9\s-]{3,35}\s+to\s+[a-z0-9\s-]{3,35}\b", re.IGNORECASE
    ),
    "Em Dash Overuse (— / ---)": re.compile(r"—|---"),
    "Excessive Bold Formatting": re.compile(r"(?:\*\*[^*]+\*\*|\\textbf\{[^}]+\})"),
}


def scan_file(path: Path) -> list[tuple[int, str, str]]:
    findings: list[tuple[int, str, str]] = []
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    buzz_re = re.compile(r"\b(" + "|".join(re.escape(w) for w in AI_BUZZWORDS) + r")\b", re.IGNORECASE)

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("%"):
            continue
        for match in buzz_re.finditer(line):
            findings.append((idx, "AI Buzzword", match.group(0)))
        for label, regex in PATTERNS.items():
            matches = list(regex.finditer(line))
            if label == "Excessive Bold Formatting" and len(matches) < 3:
                continue
            for match in matches:
                findings.append((idx, label, match.group(0)))
    return findings


def main() -> None:
    parser = argparse.ArgumentParser(description="Check a manuscript against WP:AISIGNS patterns.")
    parser.add_argument(
        "file",
        nargs="?",
        default=str(Path(__file__).resolve().parent / "paper_template" / "main.tex"),
        help="Path to .tex/.md/.txt file (defaults to paper_template/main.tex)",
    )
    args = parser.parse_args()
    target = Path(args.file)
    if not target.exists():
        print(f"[ERROR] File not found: {target}", file=sys.stderr)
        sys.exit(1)

    findings = scan_file(target)
    print(f"=== WP:AISIGNS Check: {target.name} ===")
    if not findings:
        print("[+] Clean! No common AI-writing tells detected.")
        return

    for line_no, category, snippet in findings:
        print(f"  Line {line_no:>4} | {category:<42} | {snippet}")
    print(f"\n[!] Total flagged patterns: {len(findings)}")


if __name__ == "__main__":
    main()
