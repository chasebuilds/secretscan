import re

from secretscan.corpus import (
    P,
    fake_aws,
    fake_github,
    fake_github_bad_crc,
    fake_github_pat,
    fake_google,
    fake_jwt,
    fake_pem,
    fake_slack,
    fake_stripe,
)
from secretscan.scanner import redact, scan_text


def rules(path, text, **kw):
    return [(f.rule_id, f.severity) for f in scan_text(path, text, **kw)]


def test_github(rng):
    tok = fake_github(rng)
    assert rules("a.py", f'T = "{tok}"') == [("github-token", "critical")]
    assert rules("a.py", f'T = "{fake_github_bad_crc(rng)}"') == []
    assert rules("a.py", f'T = "{fake_github_pat(rng)}"') == [("github-token", "high")]


def test_aws_needs_secret_nearby(rng):
    key_id, sec = fake_aws(rng)
    assert rules("a.py", f'ID = "{key_id}"\nSECRET = "{sec}"') == [("aws-access-key", "critical")]
    assert rules("a.py", f'ID = "{key_id}"') == [("aws-access-key", "low")]
    assert rules("a.py", 'ID = "' + P["akia"] + "IOSFODNN7" + 'EXAMPLE"') == []


def test_slack_stripe_google(rng):
    for _ in range(5):
        assert rules("a.py", f'S = "{fake_slack(rng)}"') == [("slack-token", "high")]
    assert rules("a.py", 'S = "' + P["xoxb"] + 'your-bot-token-goes-here"') == []
    live = fake_stripe(rng)
    assert rules("a.py", f'K = "{live}"')[0][1] in ("critical", "high")
    assert rules("a.py", f'K = "{fake_stripe(rng, live=False)}"') == [("stripe-key", "low")]
    assert rules("a.py", 'K = "' + P["sk_live"] + 'X' * 24 + '"') == []
    assert rules("a.py", f'G = "{fake_google(rng)}"') == [("google-api-key", "high")]


def test_private_key_needs_body(rng):
    pem = fake_pem(rng)
    assert rules("k.txt", "\n".join(pem)) == [("private-key", "high")]
    assert rules("a.py", f'if line.startswith("{pem[0]}"):') == []
    assert rules("a.py", 'K = "' + "\\n".join(pem) + '"') == [("private-key", "high")]


def test_jwt(rng):
    assert rules("a.py", f'J = "{fake_jwt(rng)}"') == [("jwt", "medium")]
    assert rules("a.py", f'J = "{fake_jwt(rng, "none")}"') == [("jwt", "low")]


def test_generic_and_controls():
    assert rules("a.py", 'DB_PASSWORD = "Tangerine!8842maple"') == [("generic-credential", "medium")]
    for line in ['DB_PASSWORD = os.environ["DB_PASSWORD"]', 'password = "changeme"', "api_key = settings.API_KEY",
                 "PASSWORD_MIN_LENGTH = 12", 'api_key = "<your-api-key>"', "token = get_token()"]:
        assert rules("a.py", line) == [], line
    assert rules("app.yaml", "  db_password: ${DB_PASSWORD}") == []


def test_entropy_controls(rng):
    rand = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") for _ in range(40))
    assert rules("a.py", f'SALT = "{rand}"') == [("high-entropy", "medium")]
    assert rules("a.py", f'SHA256 = "{rand}"') == []
    assert rules("package-lock.json", f'"x": "{rand}"') == []
    assert rules("a.py", 'ID = "123e4567-e89b-12d3-a456-426614174000"') == []
    assert rules("a.py", 'H = "processIncomingWebhookPayload2024"') == []


def test_fixture_path_downgrades(rng):
    tok = fake_github(rng)
    assert rules("tests/fixtures/a.json", f'"t": "{tok}"') == [("github-token", "medium")]


def test_inline_allow(rng):
    tok = fake_github(rng)
    assert rules("a.py", f'T = "{tok}"  # secretscan:allow') == []
    assert rules("a.py", f'T = "{tok}"  # secretscan:allow', naive=True) != []


def test_naive_flags_near_misses(rng):
    assert rules("a.py", f'T = "{fake_github_bad_crc(rng)}"', naive=True) == [("github-token", "critical")]


def test_redaction(rng):
    tok = fake_github(rng)
    red = redact(tok)
    assert red.startswith(P["ghp"]) and red.endswith(tok[-4:]) and tok[4:-4] not in red
    assert redact("short") == "****"
    assert re.fullmatch(r"\*{4}\.\.\.\w{4}", redact("A" * 20 + "b1c2"))
