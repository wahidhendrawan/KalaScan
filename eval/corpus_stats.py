#!/usr/bin/env python3
"""Print the composition of `eval/corpus.json` for the documentation.

The corpus table in `docs/methodology.md` and the totals quoted in the README
and `docs/methodology.md` are plain counts over `eval/corpus.json`; this script
computes them so the docs can be regenerated instead of hand-maintained.

    python3 eval/corpus_stats.py                # totals, splits, sources
    python3 eval/corpus_stats.py --markdown     # the methodology table
    python3 eval/corpus_stats.py --json         # machine-readable summary

Standard library only (like `eval/run_eval.py`), no network, reads no sample.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "eval" / "corpus.json"

# What each set is, for the table. A set the corpus gains later prints "-";
# add its one-line description here when it is documented.
DESCRIPTIONS = {
    ("clean", "-"): "picked: popular npm / PyPI packages and IDE extensions",
    ("clean", "fit-2026-11"): "random draw from npm and PyPI; the clean half the score weights are fitted on",
    ("clean", "random-2026-11"): "random draw from npm and PyPI",
    ("clean", "random2-2026-11"): "larger random draw from npm and PyPI",
    ("clean", "openvsx-random-2026-11"): "random draw of IDE extensions from Open VSX",
    ("clean", "openvsx-random2-2026-11"): "second random draw of IDE extensions from Open VSX",
    ("clean", "skills-picked-2026-11"): "every skill of nine vendor repositories",
    ("clean", "skills-random-2026-11"): "random draw of AI agent skills from GitHub code search",
    ("malicious", "-"): "DataDog dataset: the samples the rules were first tuned on",
    ("malicious", "holdout", "-"): "DataDog dataset: 27 early samples and 120 added in November 2026",
    ("malicious", "tune-2026-11"): "DataDog dataset: drawn for tuning and read",
    ("malicious", "tune-recent-2026-11"): "DataDog dataset: npm packages dated 2026-08-01 or later, drawn for tuning and read",
    ("malicious", "tune-fresh-2026-11"): "DataDog npm (2026-01-01 or later) and pypi_malregistry PyPI, drawn for tuning and read",
    ("malicious", "tune-ext-2026-11"): "DataDog dataset: IDE extensions drawn for tuning and read",
    ("malicious", "tune-npm-2026-11"): "DataDog dataset: npm packages dated 2026-01-01 or later, drawn for tuning and read",
    ("malicious", "tune-npm2-2026-11"): "DataDog dataset: npm packages dated January to July 2026, drawn for tuning and read",
    ("malicious", "tune-rolling-2026-11"): "samples newer than ruleset 2026.11.12, drawn for tuning and read",
    ("malicious", "tune-skills-2026-11"): "DataDog dataset: AI agent skills split by author into dev, read for tuning",
    ("malicious", "recent-2026-11"): "DataDog dataset: npm packages dated 2026-08-01 or later",
    ("malicious", "malregistry-2026-11"): "pypi_malregistry: PyPI names the DataDog dataset does not have",
    ("malicious", "fresh-2026-11"): "drawn 2026-11-18, after the last rule change: DataDog and pypi_malregistry",
    ("malicious", "fresh2-2026-11"): "drawn 2026-11-18, before ruleset 2026.11.5: DataDog and pypi_malregistry; one read sample moved to dev",
    ("malicious", "holdout", "fresh2-2026-11"): "drawn 2026-11-18, before ruleset 2026.11.5: DataDog and pypi_malregistry",
    ("malicious", "late-2026-11"): "drawn 2026-11-18: npm names dated 2026-08-01 or later the corpus did not have",
    ("malicious", "npmstudy-2026-11"): "drawn 2026-11-19 from the ASE 2026 npm study: names the DataDog dataset does not have",
    ("malicious", "rolling-2026-11"): "drawn 2026-11-21: samples newer than ruleset 2026.11.12",
    ("malicious", "skills-2026-11"): "DataDog dataset: AI agent skills split by author into holdout",
}


def load() -> list[dict]:
    with CORPUS.open(encoding="utf-8") as handle:
        return json.load(handle)["samples"]


def summary(samples: list[dict]) -> dict:
    by_label = Counter(s["label"] for s in samples)
    by_split = Counter((s["label"], s["split"]) for s in samples)
    by_source = Counter((s["label"], s.get("source", "unknown")) for s in samples)
    by_set = Counter((s["label"], s["split"], s.get("set", "-")) for s in samples)
    return {
        "total": len(samples),
        "labels": dict(by_label),
        "splits": {f"{label}/{split}": count for (label, split), count in sorted(by_split.items())},
        "sources": {
            f"{label}/{source}": count
            for (label, source), count in sorted(by_source.items())
        },
        "sets": [
            {"label": label, "split": split, "set": set_name, "entries": count}
            for (label, split, set_name), count in sorted(by_set.items())
        ],
    }


def markdown(samples: list[dict]) -> str:
    counts = Counter((s["label"], s["split"], s.get("set", "-")) for s in samples)
    lines = [
        "| label | split | `set` | entries | where from |",
        "|---|---|---|---|---|",
    ]
    for (label, split, set_name), count in sorted(counts.items()):
        description = DESCRIPTIONS.get(
            (label, split, set_name), DESCRIPTIONS.get((label, set_name), "-")
        )
        lines.append(f"| {label} | {split} | `{set_name}` | {count:,} | {description} |")
    mal = sum(1 for s in samples if s["label"] == "malicious")
    clean = sum(1 for s in samples if s["label"] == "clean")
    lines.append("")
    lines.append(
        f"{mal:,} malicious and {clean:,} clean entries "
        f"({len(samples):,} in total)."
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--markdown", action="store_true", help="print the corpus table")
    parser.add_argument("--json", action="store_true", help="print a JSON summary")
    parser.add_argument(
        "--check",
        action="store_true",
        help="fail when docs/methodology.md does not contain the current table",
    )
    args = parser.parse_args()

    samples = load()
    if args.check:
        docs = (ROOT / "docs" / "methodology.md").read_text(encoding="utf-8")
        if markdown(samples) not in docs:
            print(
                "docs/methodology.md corpus table is out of date: regenerate it with "
                "`python3 eval/corpus_stats.py --markdown`",
                file=sys.stderr,
            )
            return 1
        print("docs/methodology.md corpus table matches eval/corpus.json")
    elif args.json:
        json.dump(summary(samples), sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    elif args.markdown:
        print(markdown(samples))
    else:
        data = summary(samples)
        print(f"total: {data['total']}")
        print("labels: " + ", ".join(f"{k}={v}" for k, v in sorted(data["labels"].items())))
        print("splits:")
        for key, count in data["splits"].items():
            print(f"  {key}: {count}")
        print("sources:")
        for key, count in data["sources"].items():
            print(f"  {key}: {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
