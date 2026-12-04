"""Command line: secretscan scan | history | staged | baseline | eval | corpus."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .baseline import BASELINE_NAME, apply_baseline, load_baseline, write_baseline
from .report import render
from .scanner import RANK, SEVERITIES, at_least
from .targets import scan_history, scan_staged, scan_worktree


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("path", nargs="?", default=".", help="directory or repository (default: .)")
    p.add_argument("-f", "--format", choices=["text", "json", "sarif", "html"], default="text")
    p.add_argument("-o", "--output", help="write the report here instead of stdout")
    p.add_argument("--baseline", help=f"baseline file (default: <path>/{BASELINE_NAME} if present)")
    p.add_argument("--min-severity", choices=SEVERITIES, default="low", help="hide findings below this")
    p.add_argument("--fail-on", choices=[*SEVERITIES, "never"], default="medium",
                   help="exit 1 if any finding is at or above this (default: medium)")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="secretscan", description="Secret scanner with honest precision numbers.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, help_ in [("scan", "scan the working tree"), ("history", "scan every commit on every branch"),
                        ("staged", "scan staged files (pre-commit)")]:
        _common(sub.add_parser(name, help=help_))
    b = sub.add_parser("baseline", help="accept current findings into a fingerprint baseline")
    b.add_argument("path", nargs="?", default=".")
    b.add_argument("-o", "--output", help=f"default: <path>/{BASELINE_NAME}")
    e = sub.add_parser("eval", help="precision/recall on the synthetic corpus vs a naive regex baseline")
    e.add_argument("--tune", action="store_true", help="also print the entropy threshold sweep on the tuning seed")
    c = sub.add_parser("corpus", help="write a synthetic corpus (fake values only) to a directory")
    c.add_argument("out")
    c.add_argument("--seed", type=int, default=1)
    args = ap.parse_args(argv)

    if args.cmd == "eval":
        from .evaluate import TUNE_SEED, best_threshold, table, tune, unseen_table
        if args.tune:
            rows = tune()
            print(f"Entropy threshold sweep on seed {TUNE_SEED} (threshold, precision, recall):")
            for t, p, r in rows:
                print(f"  {t:.2f}  {p:.3f}  {r:.3f}")
            print(f"best: {best_threshold(rows):.2f}\n")
        print(table())
        print()
        print(unseen_table())
        return 0
    if args.cmd == "corpus":
        from .corpus import build
        corpus, out = build(args.seed), Path(args.out)
        for rel, text in corpus.files.items():
            (out / rel).parent.mkdir(parents=True, exist_ok=True)
            (out / rel).write_text(text, encoding="utf-8")
        print(f"wrote {len(corpus.files)} files, {len(corpus.planted)} planted fake secrets to {out}")
        return 0

    root = Path(args.path)
    if args.cmd == "baseline":
        findings = scan_worktree(root)
        dest = Path(args.output) if args.output else root / BASELINE_NAME
        write_baseline(dest, findings)
        print(f"baseline: {len(findings)} fingerprints written to {dest}")
        return 0

    try:
        findings = {"scan": scan_worktree, "history": scan_history, "staged": scan_staged}[args.cmd](root)
    except RuntimeError as exc:
        print(f"secretscan: {exc}", file=sys.stderr)
        return 2
    base = Path(args.baseline) if args.baseline else root / BASELINE_NAME
    findings = at_least(apply_baseline(findings, load_baseline(base)), args.min_severity)
    report = render(findings, args.format, target=f"{args.cmd} {root.name or root}")
    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)
    failing = args.fail_on != "never" and any(RANK[f.severity] >= RANK[args.fail_on] for f in findings)
    return 1 if failing else 0


if __name__ == "__main__":
    raise SystemExit(main())
