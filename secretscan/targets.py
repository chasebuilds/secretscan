"""Where text comes from: the working tree, git history, or the index (staged files)."""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Iterator
from pathlib import Path

from .scanner import Finding, scan_text

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache",
             ".ruff_cache", ".pytest_cache", "dist", "build"}
SKIP_FILES = {".secretscan-baseline.json"}
MAX_BYTES = 2_000_000


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), "-c", "core.quotepath=false", *args],
                          capture_output=True, check=False)


def _decode(data: bytes) -> str | None:
    if b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def iter_worktree(root: Path) -> Iterator[tuple[str, str]]:
    """Yield (relative path, text). Inside a git repo, honour .gitignore via ls-files."""
    root = root.resolve()
    res = _git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    if res.returncode == 0:
        rels = [p for p in res.stdout.decode("utf-8", "replace").split("\0") if p]
    else:
        rels = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in filenames:
                rels.append(os.path.relpath(os.path.join(dirpath, name), root).replace("\\", "/"))
    for rel in sorted(rels):
        if rel.rsplit("/", 1)[-1] in SKIP_FILES:
            continue
        p = root / rel
        try:
            if not p.is_file() or p.stat().st_size > MAX_BYTES:
                continue
            text = _decode(p.read_bytes())
        except OSError:
            continue
        if text is not None:
            yield rel, text


def scan_worktree(root: Path, **kw) -> list[Finding]:
    return [f for rel, text in iter_worktree(root) for f in scan_text(rel, text, **kw)]


def scan_staged(repo: Path, **kw) -> list[Finding]:
    """Scan the staged version of each added/changed file (what the commit will contain)."""
    res = _git(repo, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR")
    if res.returncode != 0:
        raise RuntimeError(res.stderr.decode(errors="replace").strip() or "git diff --cached failed")
    out: list[Finding] = []
    for rel in filter(None, res.stdout.decode("utf-8", "replace").split("\0")):
        if rel.rsplit("/", 1)[-1] in SKIP_FILES:
            continue
        blob = _git(repo, "show", f":{rel}")
        text = _decode(blob.stdout) if blob.returncode == 0 else None
        if text is not None:
            out.extend(scan_text(rel, text, **kw))
    return out


HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def scan_history(repo: Path, **kw) -> list[Finding]:
    """Scan every line added in any commit on any branch (`git log -p --all`).

    Streams the log so memory stays flat. A secret seen in several commits is
    reported once, at the oldest commit that added it.
    """
    cmd = ["git", "-C", str(repo), "-c", "core.quotepath=false", "log", "-p", "--all", "--no-color",
           "--no-ext-diff", "--unified=0", "--format=%x00%H %aI"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    seen: dict[str, Finding] = {}
    commit = date = path = None
    added: list[str] = []
    numbers: list[int] = []
    next_no = 0

    def flush() -> None:
        if path and added:
            for f in scan_text(path, "\n".join(added), **kw):
                f.line = numbers[f.line - 1]
                f.extra_lines = ()
                f.commit, f.author_date = commit, date
                seen[f.fingerprint] = f  # log is newest first, so the last write is the oldest
        added.clear()
        numbers.clear()

    assert proc.stdout is not None
    for raw in proc.stdout:
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        if line.startswith("\0"):
            flush()
            commit, date = line[1:].split(" ", 1)
            path = None
        elif line.startswith("diff --git "):
            flush()
            path = None
        elif line.startswith("+++ "):
            path = None if line[4:] == "/dev/null" else line[6:] if line[4:6] == "b/" else line[4:]
        elif line.startswith("@@"):
            m = HUNK.match(line)
            next_no = int(m.group(1)) if m else 0
        elif line.startswith("+") and path:
            added.append(line[1:])
            numbers.append(next_no)
            next_no += 1
    flush()
    proc.wait()
    if proc.returncode not in (0, None):
        raise RuntimeError(f"git log failed in {repo}")
    return sorted(seen.values(), key=lambda f: (f.path, f.line))
