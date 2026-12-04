"""Precision and recall on the synthetic corpus, with and without validators."""

from __future__ import annotations

import random
from collections import defaultdict
from dataclasses import dataclass, field

from .corpus import ALNUM, HEXD, KINDS, build, rs
from .scanner import RANK, scan_text

TUNE_SEED = 0
EVAL_SEEDS = (1, 2, 3, 4, 5)


@dataclass
class Tally:
    tp: int = 0
    fp: int = 0
    found: int = 0
    total: int = 0

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else float("nan")

    @property
    def recall(self) -> float:
        return self.found / self.total if self.total else float("nan")


@dataclass
class Result:
    overall: Tally = field(default_factory=Tally)
    by_rule: dict[str, Tally] = field(default_factory=lambda: defaultdict(Tally))  # precision of each rule
    by_kind: dict[str, Tally] = field(default_factory=lambda: defaultdict(Tally))  # recall of each planted kind


def evaluate(seeds=EVAL_SEEDS, *, naive: bool = False, min_severity: str = "medium",
             entropy_threshold: float | None = None) -> Result:
    """A finding counts as a positive prediction at `min_severity` or above.

    A prediction is a true positive when its file and line match a planted
    secret's lines. Recall is per planted secret: found if any rule hit it.
    """
    res = Result()
    for seed in seeds:
        corpus = build(seed)
        truth: dict[tuple[str, int], int] = {}
        for n, p in enumerate(corpus.planted):
            for ln in p.lines:
                truth[(p.path, ln)] = n
        hit: set[int] = set()
        for path, text in corpus.files.items():
            for f in scan_text(path, text, naive=naive, entropy_threshold=entropy_threshold):
                if RANK[f.severity] < RANK[min_severity]:
                    continue
                n = truth.get((path, f.line))
                t = res.by_rule[f.rule_id]
                if n is None:
                    t.fp += 1
                    res.overall.fp += 1
                else:
                    t.tp += 1
                    res.overall.tp += 1
                    hit.add(n)
        for n, p in enumerate(corpus.planted):
            k = res.by_kind[p.kind]
            k.total += 1
            res.overall.total += 1
            if n in hit:
                k.found += 1
                res.overall.found += 1
    return res


def tune(seed: int = TUNE_SEED) -> list[tuple[float, float, float]]:
    """Sweep the normalized-entropy threshold on the tuning seed only."""
    rows = []
    for t in [x / 100 for x in range(76, 97, 2)]:
        r = evaluate((seed,), entropy_threshold=t)
        e = r.by_rule.get("high-entropy")
        rows.append((t, e.precision if e else float("nan"), r.by_kind["entropy"].recall))
    return rows


def pct(x: float) -> str:
    return "n/a" if x != x else f"{100 * x:.1f}%"


def table(seeds=EVAL_SEEDS) -> str:
    full, naive = evaluate(seeds), evaluate(seeds, naive=True)
    out = [f"Seeds {', '.join(map(str, seeds))} (entropy threshold tuned on seed {TUNE_SEED} only). "
           f"{full.overall.total} planted secrets.", "",
           "| Rule / kind | Precision (secretscan) | Precision (naive regex) | Recall (secretscan) | Recall (naive) |",
           "|---|---|---|---|---|"]
    rule_for = {k: k for k in KINDS} | {"github": "github-token", "aws": "aws-access-key", "slack": "slack-token",
                                         "stripe": "stripe-key", "google": "google-api-key",
                                         "generic": "generic-credential", "entropy": "high-entropy"}
    for kind in KINDS:
        rid = rule_for[kind]
        out.append(f"| {rid} | {pct(full.by_rule[rid].precision)} ({full.by_rule[rid].fp} FP) | "
                   f"{pct(naive.by_rule[rid].precision)} ({naive.by_rule[rid].fp} FP) | "
                   f"{pct(full.by_kind[kind].recall)} | {pct(naive.by_kind[kind].recall)} |")
    o, n = full.overall, naive.overall
    out.append(f"| **overall** | **{pct(o.precision)}** ({o.fp} FP) | **{pct(n.precision)}** ({n.fp} FP) | "
               f"**{pct(o.recall)}** | **{pct(n.recall)}** |")
    return "\n".join(out)


def best_threshold(rows: list[tuple[float, float, float]]) -> float:
    """Highest F1 on the tuning seed; ties go to the stricter threshold."""
    def f1(p: float, r: float) -> float:
        return 0.0 if p != p or p + r == 0 else 2 * p * r / (p + r)
    return max(rows, key=lambda row: (round(f1(row[1], row[2]), 6), row[0]))[0]


UNSEEN = {  # token formats no rule knows about; prefixes joined at run time
    "npm": lambda r: "np" + "m_" + rs(r, 36),
    "openai-project": lambda r: "sk-" + "proj-" + rs(r, 48, ALNUM + "-_"),
    "twilio": lambda r: "S" + "K" + rs(r, 32, HEXD),
    "gitlab": lambda r: "gl" + "pat-" + rs(r, 20, ALNUM + "-_"),
    "digitalocean": lambda r: "dop" + "_v1_" + rs(r, 64, HEXD),
}


def unseen_probe(seed: int = 99, per_format: int = 40) -> dict[str, tuple[float, float]]:
    """Recall on formats with no dedicated rule: (with a keyword name, with a neutral name)."""
    rng = random.Random(seed)
    out = {}
    for name, make in UNSEEN.items():
        hits = [0, 0]
        for _ in range(per_format):
            for slot, var in enumerate(("SERVICE_TOKEN", "UPSTREAM")):
                fs = scan_text("src/app/settings.py", f'{var} = "{make(rng)}"\n')
                hits[slot] += any(RANK[f.severity] >= RANK["medium"] for f in fs)
        out[name] = (hits[0] / per_format, hits[1] / per_format)
    return out


def unseen_table() -> str:
    rows = ["| Unseen format | Recall, keyword name | Recall, neutral name |", "|---|---|---|"]
    rows += [f"| {k} | {pct(a)} | {pct(b)} |" for k, (a, b) in unseen_probe().items()]
    return "\n".join(rows)
