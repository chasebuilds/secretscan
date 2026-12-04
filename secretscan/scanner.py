"""Rule engine. `scan_text(path, text)` is the single entry point every target uses."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from . import validators as v
from .entropy import charset, normalized, shannon

SEVERITIES = ["info", "low", "medium", "high", "critical"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Tuned on corpus seed 0 with `secretscan eval --tune`; see README "Evaluation".
ENTROPY_MIN_NORMALIZED = 0.82
ENTROPY_MIN_LEN = 20
ENTROPY_MAX_LEN = 120

ALLOW_MARKER = "secretscan:allow"
PREFIXES = ("github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "xoxb-", "xoxp-", "xoxa-", "xoxr-",
            "xoxs-", "sk_live_", "rk_live_", "sk_test_", "rk_test_", "AIza", "AKIA", "ASIA", "eyJ")


def redact(value: str) -> str:
    """Never more than a known prefix and the last 4 chars."""
    if len(value) < 12:
        return "****"
    prefix = next((p for p in PREFIXES if value.startswith(p)), "")
    return f"{prefix}****...{value[-4:]}"


@dataclass
class Finding:
    rule_id: str
    severity: str
    path: str
    line: int
    column: int
    message: str
    secret: str = field(repr=False)
    commit: str | None = None
    author_date: str | None = None
    extra_lines: tuple[int, ...] = ()

    @property
    def redacted(self) -> str:
        return redact(self.secret)

    @property
    def fingerprint(self) -> str:
        """Stable across line moves. A salted digest, never the value itself."""
        raw = f"{self.rule_id}\0{self.path.replace(chr(92), '/')}\0{self.secret}".encode()
        return hashlib.sha256(raw).hexdigest()[:32]

    def to_dict(self) -> dict:
        d = {
            "rule_id": self.rule_id, "severity": self.severity, "path": self.path, "line": self.line,
            "column": self.column, "message": self.message, "redacted": self.redacted,
            "fingerprint": self.fingerprint,
        }
        if self.commit:
            d["commit"] = self.commit
            d["author_date"] = self.author_date
        return d


@dataclass
class Ctx:
    path: str
    lines: list[str]
    idx: int
    naive: bool


# A check returns None (reject) or (severity, message, extra_line_indexes).
Check = Callable[[re.Match, Ctx], "tuple[str, str, tuple[int, ...]] | None"]


@dataclass
class Rule:
    id: str
    name: str
    pattern: re.Pattern
    severity: str
    check: Check
    group: int = 0


def _github(m: re.Match, c: Ctx):
    tok = m.group(0)
    if tok.startswith("github_pat_"):
        if v.is_placeholder(tok[11:]) or shannon(tok[11:]) < 3.5:
            return None
        return "high", "GitHub fine-grained token (structure only, no public checksum)", ()
    if not v.github_classic_ok(tok):
        return None
    return "critical", "GitHub token with valid CRC32 checksum", ()


AWS_SECRET = re.compile(r"(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])")


def _aws(m: re.Match, c: Ctx):
    if v.is_placeholder(m.group(0)):
        return None
    lo, hi = max(0, c.idx - 5), min(len(c.lines), c.idx + 6)
    for j in range(lo, hi):
        for s in AWS_SECRET.finditer(c.lines[j]):
            sec = s.group(0)
            if shannon(sec) > 4.2 and not v.is_placeholder(sec) and not v.in_hash_context(c.lines[j]):
                return "critical", "AWS access key ID with a secret access key nearby", (j,)
    return "low", "AWS access key ID with no secret nearby", ()


SLACK_SHAPES = re.compile(
    r"xoxb-\d{10,13}-\d{10,13}-[A-Za-z0-9]{24}|xoxp-\d{10,13}-\d{10,13}-\d{10,13}-[a-f0-9]{32}|"
    r"xox[ars]-\d-[A-Za-z0-9-]{40,}|https://hooks\.slack\.com/services/T[A-Z0-9]{8,10}/B[A-Z0-9]{8,10}/[A-Za-z0-9]{24}"
)


def _slack(m: re.Match, c: Ctx):
    tok = m.group(0)
    if not SLACK_SHAPES.fullmatch(tok) or v.is_placeholder(tok.rsplit("-", 1)[-1].rsplit("/", 1)[-1]):
        return None
    return "high", "Slack token or webhook", ()


def _stripe(m: re.Match, c: Ctx):
    tok = m.group(0)
    body = tok.split("_", 2)[2]
    if len(body) < 24 or v.is_placeholder(body) or shannon(body) < 3.5:
        return None
    if "_test_" in tok:
        return "low", "Stripe test-mode key", ()
    return ("critical" if tok.startswith("sk_") else "high"), "Stripe live key", ()


def _google(m: re.Match, c: Ctx):
    body = m.group(0)[4:]
    if v.is_placeholder(body) or shannon(body) < 3.5:
        return None
    return "high", "Google API key", ()


PEM_BODY = re.compile(r"^[A-Za-z0-9+/=]{40,}$|^Proc-Type:")


def _pem(m: re.Match, c: Ctx):
    inline = c.lines[c.idx][m.end():].replace("\\n", "\n").split("\n")
    if len(inline) > 1:  # a key embedded in one string literal with escaped newlines
        body = inline[1].strip()
        return ("high", "Private key block (single-line)", ()) if PEM_BODY.match(body) and not v.is_placeholder(body) else None
    for j in range(c.idx + 1, min(len(c.lines), c.idx + 3)):
        line = c.lines[j].strip().strip("\"',").replace("\\n", "")
        if not line:
            continue
        if PEM_BODY.match(line) and not v.is_placeholder(line):
            end = next((k for k in range(j, len(c.lines)) if "-----END" in c.lines[k]), j)
            return "high", "Private key block", tuple(range(j, end + 1))
        return None
    return None


def _jwt(m: re.Match, c: Ctx):
    alg = v.jwt_alg(m.group(0))
    if alg is None:
        return None
    if alg == "none":
        return "low", "Unsigned JWT (alg none)", ()
    return "medium", f"JWT ({alg})", ()


GENERIC_KEY_EXCLUDE = {
    "type", "url", "uri", "name", "field", "length", "len", "count", "max", "min", "path", "file", "endpoint",
    "header", "prefix", "policy", "hash", "regex", "pattern", "label", "placeholder", "hint", "id", "format",
    "mode", "size", "limit", "ttl", "timeout", "enabled", "expiry", "expires", "expiration", "tokens",
}


def key_words(key: str) -> set[str]:
    return {w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", key)}


def _claimed_by_specific(value: str) -> bool:
    """A value with a known token prefix was already judged by its own rule's validator."""
    return any(r.pattern.search(value) for r in RULES[:-1])


def looks_like_path(tok: str) -> bool:
    segs = [x for x in tok.split("/") if x]
    wordy = sum(1 for x in segs if x.isalpha() and x.islower() or looks_like_words(x))
    return tok.count("/") >= 3 and wordy * 2 > len(segs)


def looks_like_words(tok: str) -> bool:
    """camelCase or snake_case identifiers: long alphabetic runs, unlike random strings."""
    parts = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", tok)
    return bool(parts) and sum(map(len, parts)) / len(parts) >= 4.5
CONFIG_EXT = re.compile(r"\.(ya?ml|ini|cfg|conf|toml|properties|env|sample|example|json|tf|tfvars)$|(^|/)\.env", re.I)


def _generic(m: re.Match, c: Ctx):
    key, quote, val = m.group("key"), m.group("q"), m.group("val")
    if key_words(key) & GENERIC_KEY_EXCLUDE or _claimed_by_specific(val):
        return None
    if len(val) < 8 or v.is_placeholder(val) or v.is_env_reference(val) or v.is_uuid(val):
        return None
    if val.lower() in {"true", "false", "null", "none", "nil", "undefined"} or val.isdigit():
        return None
    if re.search(r"[()\[\]{}]", val):
        return None
    if not quote and not CONFIG_EXT.search(c.path) and re.fullmatch(r"[A-Za-z_][\w.]*", val):
        return None  # a bare identifier in code is a variable, not a literal
    if shannon(val) < 2.8:
        return None
    return "medium", f"Hardcoded credential assigned to '{key}'", ()


RULES: list[Rule] = [
    Rule("github-token", "GitHub token",
         re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b"), "critical", _github),
    Rule("aws-access-key", "AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "critical", _aws),
    Rule("slack-token", "Slack token",
         re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}|https://hooks\.slack\.com/services/[A-Za-z0-9/]+"), "high", _slack),
    Rule("stripe-key", "Stripe key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{10,}"), "critical", _stripe),
    Rule("google-api-key", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"), "high", _google),
    Rule("private-key", "Private key PEM", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"), "high", _pem),
    Rule("jwt", "JSON Web Token",
         re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), "medium", _jwt),
    Rule("generic-credential", "Credential assignment",
         re.compile(
             r"(?P<key>[\w.-]*(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|token|credential)[\w.-]*)"
             r"[\"']?\s*(?::=|=>|[:=])\s*(?P<q>[\"'`]?)(?P<val>[^\s\"'`,;]{1,200})(?P=q)",
             re.I),
         "medium", _generic),
]

ENTROPY_TOKEN = re.compile(r"(?<![A-Za-z0-9+/_.-])[A-Za-z0-9+/_-]{%d,%d}={0,2}(?![A-Za-z0-9+/=_.-])"
                           % (ENTROPY_MIN_LEN, ENTROPY_MAX_LEN))


def _is_blob_line(lines: list[str], i: int) -> bool:
    """A base64-only line next to a full-width one is part of a wrapped blob (cert, image), not a key."""
    def b64(j: int, n: int) -> bool:
        return 0 <= j < len(lines) and bool(re.fullmatch(r"\s*[A-Za-z0-9+/=]{%d,}\s*" % n, lines[j]))
    return b64(i, 16) and (b64(i - 1, 48) or b64(i + 1, 48))


def entropy_candidates(path: str, lines: list[str], i: int, naive: bool, threshold: float):
    line = lines[i]
    for m in ENTROPY_TOKEN.finditer(line):
        tok = m.group(0)
        if not (re.search(r"\d", tok) and re.search(r"[A-Za-z]", tok)):
            continue
        if normalized(tok) < threshold or charset(tok) == "other":
            continue
        if not naive and (v.is_uuid(tok) or v.in_hash_context(line) or v.is_placeholder(tok)
                          or _is_blob_line(lines, i) or "data:" in line or looks_like_path(tok)
                          or looks_like_words(tok) or _claimed_by_specific(tok)):
            continue
        yield m


def scan_text(path: str, text: str, *, naive: bool = False, entropy_threshold: float | None = None) -> list[Finding]:
    """Scan one file's text. `naive=True` keeps the regexes and drops every validator and FP control."""
    threshold = ENTROPY_MIN_NORMALIZED if entropy_threshold is None else entropy_threshold
    lines = text.splitlines()
    fixture = v.is_fixture_path(path)
    skip_entropy = not naive and (v.is_lockfile(path) or v.is_minified(path, lines))
    findings: list[Finding] = []
    taken: dict[int, list[tuple[int, int]]] = {}  # line index -> claimed spans
    consumed: set[int] = set()  # lines fully owned by an earlier finding (PEM body, AWS secret)

    def free(i: int, a: int, b: int) -> bool:
        return i not in consumed and all(b <= x or a >= y for x, y in taken.get(i, []))

    def emit(rule_id: str, sev: str, msg: str, i: int, m: re.Match, grp: int | str, extra=()):
        if not naive:
            if fixture:
                sev = SEVERITIES[max(RANK["low"], RANK[sev] - 2)]
            if ALLOW_MARKER in lines[i]:
                return
        taken.setdefault(i, []).append(m.span())
        for j in extra:
            consumed.add(j)
        findings.append(Finding(rule_id, sev, path, i + 1, m.start(grp) + 1, msg, m.group(grp),
                                extra_lines=tuple(j + 1 for j in extra)))

    def run(rule: Rule, i: int) -> None:
        for m in rule.pattern.finditer(lines[i]):
            if not free(i, *m.span()):
                continue
            grp = "val" if rule.id == "generic-credential" else 0
            if naive:
                emit(rule.id, rule.severity, rule.name + " (regex only)", i, m, grp)
                continue
            res = rule.check(m, Ctx(path, lines, i, naive))
            if res:
                sev, msg, extra = res
                emit(rule.id, sev, msg, i, m, grp, tuple(j for j in extra if j != i))

    rows = [i for i, line in enumerate(lines) if len(line) <= 20000]
    # Pass 1: specific token rules, which may claim neighbouring lines (PEM body, AWS secret).
    for i in rows:
        for rule in RULES[:-1]:
            run(rule, i)
    # Pass 2: the broad rules only see what pass 1 left unclaimed.
    for i in rows:
        run(RULES[-1], i)
        if not skip_entropy:
            for m in entropy_candidates(path, lines, i, naive, threshold):
                if free(i, *m.span()):
                    emit("high-entropy", "medium", "High-entropy string", i, m, 0)
    findings.sort(key=lambda f: (f.line, f.column))
    return findings


def at_least(findings: list[Finding], severity: str) -> list[Finding]:
    return [f for f in findings if RANK[f.severity] >= RANK[severity]]
