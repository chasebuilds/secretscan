"""Validators and false-positive controls. Each returns plain data, no I/O."""

from __future__ import annotations

import base64
import json
import re
import zlib

from .entropy import shannon

B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def base62(n: int, width: int = 6) -> str:
    out = ""
    while n:
        n, r = divmod(n, 62)
        out = B62[r] + out
    return out.rjust(width, "0")


def github_checksum(body30: str) -> str:
    """Last 6 chars of a classic GitHub token: CRC32 of the 30 random chars, base62."""
    return base62(zlib.crc32(body30.encode()))


def github_classic_ok(token: str) -> bool:
    body = token.partition("_")[2]
    return len(body) == 36 and github_checksum(body[:30]) == body[30:]


def b64url_decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


JWT_ALGS = {f"{f}{n}" for f in ("HS", "RS", "ES", "PS") for n in (256, 384, 512)} | {"EdDSA", "none"}


def jwt_alg(token: str) -> str | None:
    """Return the header alg if the token decodes as a JWT, else None."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(b64url_decode(parts[0]))
        payload = json.loads(b64url_decode(parts[1]))
        sig = b64url_decode(parts[2]) if parts[2] else b""
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    alg = header.get("alg")
    if alg not in JWT_ALGS:
        return None
    if alg != "none" and len(sig) < 16:
        return None
    return alg


PLACEHOLDER_WORDS = (
    "xxxx", "changeme", "change_me", "change-me", "example", "placeholder", "dummy", "sample",
    "redacted", "your_", "your-", "yourkey", "insert", "replace", "todo", "fixme", "****",
    "12345678", "abcdefgh", "password", "secret", "notreal", "not-a-real", "not_real", "foobar",
)


def is_placeholder(value: str) -> bool:
    v = value.lower()
    if any(w in v for w in PLACEHOLDER_WORDS):
        return True
    if re.fullmatch(r"<[^>]*>|\[[^\]]*\]|\{[^}]*\}|%[^%]*%", value):
        return True
    core = re.sub(r"^[a-z]+_(live|test)_|^(gh[pousr]_|github_pat_|xox[a-z]-|AIza|AKIA|ASIA)", "", value)
    return len(set(core.lower())) <= 4


ENV_REF = re.compile(
    r"^\$|\$\{|\$\(|\{\{|%\(|process\.env|os\.environ|getenv|ENV\[|System\.getenv|secrets\.|vault:|ssm:|arn:aws"
)


def is_env_reference(value: str) -> bool:
    return bool(ENV_REF.search(value))


UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def is_uuid(value: str) -> bool:
    return bool(UUID.fullmatch(value))


HASH_CONTEXT = re.compile(
    r"integrity|sha1|sha-1|sha256|sha-256|sha384|sha512|md5|checksum|hash|digest|commit|revision|\brev\b|"
    r"etag|resolved|fingerprint|uuid|guid|\bsum\b|h1:",
    re.I,
)


def in_hash_context(line: str) -> bool:
    return bool(HASH_CONTEXT.search(line))


LOCKFILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock", "cargo.lock",
    "go.sum", "composer.lock", "gemfile.lock", "uv.lock", "npm-shrinkwrap.json",
}


def is_lockfile(path: str) -> bool:
    return path.replace("\\", "/").rsplit("/", 1)[-1].lower() in LOCKFILES


FIXTURE_PATH = re.compile(
    r"(^|/)(tests?|spec|specs|__tests__|fixtures?|testdata|mocks?|__mocks__|examples?)(/|$)|"
    r"(^|/)test_[^/]*$|_test\.[a-z]+$|\.(spec|test)\.[a-z]+$",
    re.I,
)


def is_fixture_path(path: str) -> bool:
    return bool(FIXTURE_PATH.search(path.replace("\\", "/")))


def is_minified(path: str, lines: list[str]) -> bool:
    if re.search(r"\.min\.(js|css)$", path):
        return True
    return bool(lines) and sum(map(len, lines)) / len(lines) > 400


def looks_random(value: str, min_bits: float = 3.0) -> bool:
    return shannon(value) >= min_bits
