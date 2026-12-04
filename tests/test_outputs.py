import json

from secretscan.baseline import apply_baseline, load_baseline, write_baseline
from secretscan.corpus import build, fake_aws, fake_github
from secretscan.report import render, to_sarif, validate_sarif
from secretscan.scanner import scan_text


def sample(rng):
    key_id, sec = fake_aws(rng)
    tok = fake_github(rng)
    text = f'T = "{tok}"\nID = "{key_id}"\nSECRET = "{sec}"\nX = "<b>"\n'
    return scan_text("src/a<b>.py", text), [tok, key_id, sec]


def test_no_format_leaks_values(rng):
    findings, secrets = sample(rng)
    assert len(findings) == 2
    for fmt in ("text", "json", "sarif", "html"):
        out = render(findings, fmt, "t")
        for s in secrets:
            assert s not in out, fmt
            assert s[4:-4] not in out, fmt


def test_sarif_structure(rng):
    findings, _ = sample(rng)
    doc = to_sarif(findings)
    assert validate_sarif(doc) == []
    assert doc["runs"][0]["results"][0]["level"] == "error"
    json.dumps(doc)
    bad = json.loads(json.dumps(doc))
    bad["runs"][0]["results"][0]["level"] = "fatal"
    bad["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] = 0
    assert len(validate_sarif(bad)) == 2
    assert validate_sarif(to_sarif([])) == []


def test_html_escapes_and_is_glass(rng):
    findings, _ = sample(rng)
    html = render(findings, "html")
    assert "src/a&lt;b&gt;.py" in html and "backdrop-filter" in html


def test_baseline_stores_fingerprints_only(rng, tmp_path):
    findings, secrets = sample(rng)
    path = tmp_path / ".secretscan-baseline.json"
    write_baseline(path, findings)
    raw = path.read_text()
    assert all(s not in raw for s in secrets)
    assert apply_baseline(findings, load_baseline(path)) == []


def test_corpus_is_deterministic_and_marked():
    a, b = build(3), build(3)
    assert a.files == b.files and len(a.files) > 250
    assert all("FAKE TEST VALUES" in t for p, t in a.files.items() if not p.endswith((".b64", ".css", "go.sum")))
