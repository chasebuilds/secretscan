import random

from secretscan import validators as v
from secretscan.corpus import fake_github, fake_github_bad_crc, fake_jwt
from secretscan.entropy import charset, normalized, shannon


def test_github_checksum_roundtrip(rng):
    for kind in ("ghp", "gho", "ghs"):
        assert v.github_classic_ok(fake_github(rng, kind))


def test_github_bad_checksum_rejected(rng):
    assert not any(v.github_classic_ok(fake_github_bad_crc(rng)) for _ in range(50))


def test_base62_padding():
    assert v.base62(0) == "000000"
    assert v.base62(61) == "00000z"


def test_jwt_alg(rng):
    assert v.jwt_alg(fake_jwt(rng, "HS256")) == "HS256"
    assert v.jwt_alg(fake_jwt(rng, "none")) == "none"
    assert v.jwt_alg("eyJhbGciOi.eyJzdWIi.abc") is None


def test_placeholders():
    for s in ["changeme", "<your-api-key>", "xxxxxxxxxxxx", "EXAMPLE_KEY_123", "${DB_PASSWORD}"[2:-1] + "_example"]:
        assert v.is_placeholder(s)
    assert not v.is_placeholder("Tq9vR2mZx81LpWc4")


def test_env_reference():
    assert v.is_env_reference("${DB_PASSWORD}")
    assert v.is_env_reference("process.env.TOKEN")
    assert not v.is_env_reference("Tq9vR2mZx81LpWc4")


def test_contexts():
    assert v.is_uuid("123e4567-e89b-12d3-a456-426614174000")
    assert v.in_hash_context('"integrity": "sha512-abc"')
    assert v.is_lockfile("web/package-lock.json")
    assert v.is_fixture_path("tests/fixtures/a.json")
    assert v.is_fixture_path("src/user.test.js")
    assert not v.is_fixture_path("src/app/main.py")


def test_entropy():
    r = random.Random(7)
    rand = "".join(r.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") for _ in range(40))
    assert shannon("aaaa") == 0
    assert charset("deadbeef") == "hex"
    assert normalized(rand) > 0.82 > normalized("aaaaaaaaaaaaaaaaaaaaaaab")
