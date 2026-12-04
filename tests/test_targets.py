from secretscan.cli import main
from secretscan.corpus import fake_github, fake_stripe
from secretscan.targets import scan_history, scan_staged, scan_worktree

from .conftest import git


def test_history_finds_deleted_secret_on_other_branch(repo, rng):
    tok = fake_github(rng)
    (repo / "a.py").write_text("x = 1\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "init")
    git(repo, "checkout", "-qb", "feature")
    (repo / "cfg.py").write_text(f'# FAKE TEST VALUE\nT = "{tok}"\n')
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "add token")
    (repo / "cfg.py").write_text("T = None\n")
    git(repo, "commit", "-qam", "remove token")
    git(repo, "checkout", "-q", "main")
    assert scan_worktree(repo) == []
    found = scan_history(repo)
    assert [(f.rule_id, f.path, f.line) for f in found] == [("github-token", "cfg.py", 2)]
    sha = git(repo, "rev-parse", "feature~1").strip()
    assert found[0].commit == sha and found[0].author_date


def test_staged_and_cli_exit_codes(repo, rng, capsys):
    (repo / "pay.py").write_text(f'K = "{fake_stripe(rng)}"\n')
    assert scan_staged(repo) == []
    git(repo, "add", "pay.py")
    assert [f.rule_id for f in scan_staged(repo)] == ["stripe-key"]
    assert main(["staged", str(repo)]) == 1
    assert main(["staged", str(repo), "--fail-on", "never"]) == 0
    out = capsys.readouterr().out
    assert "stripe-key" in out and "****" in out


def test_worktree_respects_gitignore(repo, rng):
    (repo / ".gitignore").write_text("secret_out/\n")
    (repo / "secret_out").mkdir()
    (repo / "secret_out" / "x.py").write_text(f'T = "{fake_github(rng)}"\n')
    assert scan_worktree(repo) == []


def test_cli_baseline_roundtrip(tmp_path, rng):
    (tmp_path / "a.py").write_text(f'T = "{fake_github(rng)}"\n')
    assert main(["scan", str(tmp_path), "-f", "json"]) == 1
    assert main(["baseline", str(tmp_path)]) == 0
    assert main(["scan", str(tmp_path)]) == 0
    assert main(["scan", str(tmp_path), "-f", "sarif", "-o", str(tmp_path / "r.sarif")]) == 0
