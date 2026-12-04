"""Output formats. Every format goes through Finding.redacted; raw values never leave the scanner."""

from __future__ import annotations

import html
import json
from collections import Counter

from . import __version__
from .scanner import RANK, RULES, SEVERITIES, Finding

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
RULE_NAMES = {r.id: r.name for r in RULES} | {"high-entropy": "High-entropy string"}


def _where(f: Finding) -> str:
    at = f"{f.path}:{f.line}"
    return f"{at} @ {f.commit[:10]} ({f.author_date})" if f.commit else at


def to_text(findings: list[Finding]) -> str:
    if not findings:
        return "secretscan: no findings\n"
    rows = [f"{f.severity.upper():8} {f.rule_id:18} {_where(f)}  {f.redacted}" for f in findings]
    counts = Counter(f.severity for f in findings)
    summary = ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITIES) if counts[s])
    return "\n".join(rows) + f"\n\n{len(findings)} findings ({summary})\n"


def to_json(findings: list[Finding]) -> str:
    return json.dumps({"tool": "secretscan", "version": __version__,
                       "findings": [f.to_dict() for f in findings]}, indent=2) + "\n"


def to_sarif(findings: list[Finding]) -> dict:
    used = sorted({f.rule_id for f in findings})
    results = []
    for f in findings:
        r = {
            "ruleId": f.rule_id,
            "ruleIndex": used.index(f.rule_id),
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.message}: {f.redacted}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.path.replace("\\", "/")},
                "region": {"startLine": f.line, "startColumn": f.column},
            }}],
            "partialFingerprints": {"secretscan/v1": f.fingerprint},
            "properties": {"severity": f.severity},
        }
        if f.commit:
            r["properties"].update(commit=f.commit, authorDate=f.author_date)
        results.append(r)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "secretscan", "version": __version__,
                "informationUri": "https://github.com/chasebuilds/secretscan",
                "rules": [{"id": rid, "name": RULE_NAMES.get(rid, rid),
                           "shortDescription": {"text": RULE_NAMES.get(rid, rid)}} for rid in used],
            }},
            "results": results,
        }],
    }


def validate_sarif(doc: dict) -> list[str]:
    """Structural check against the SARIF 2.1.0 required fields we emit. Returns problems."""
    errs: list[str] = []
    if doc.get("version") != "2.1.0":
        errs.append("version must be 2.1.0")
    if "sarif-2.1.0" not in doc.get("$schema", ""):
        errs.append("$schema must reference sarif-2.1.0")
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        return errs + ["runs must be a non-empty array"]
    for ri, run in enumerate(runs):
        driver = run.get("tool", {}).get("driver", {})
        if not isinstance(driver.get("name"), str):
            errs.append(f"runs[{ri}].tool.driver.name missing")
        rules = driver.get("rules", [])
        ids = [r.get("id") for r in rules]
        if len(set(ids)) != len(ids) or not all(isinstance(i, str) for i in ids):
            errs.append(f"runs[{ri}] rule ids must be unique strings")
        for i, res in enumerate(run.get("results", [])):
            where = f"runs[{ri}].results[{i}]"
            if res.get("level") not in {"none", "note", "warning", "error"}:
                errs.append(f"{where}.level invalid")
            if not isinstance(res.get("message", {}).get("text"), str):
                errs.append(f"{where}.message.text missing")
            idx = res.get("ruleIndex")
            if idx is not None and (not isinstance(idx, int) or idx >= len(ids) or ids[idx] != res.get("ruleId")):
                errs.append(f"{where}.ruleIndex does not point at ruleId")
            for loc in res.get("locations", []):
                pl = loc.get("physicalLocation", {})
                if not isinstance(pl.get("artifactLocation", {}).get("uri"), str):
                    errs.append(f"{where} artifactLocation.uri missing")
                line = pl.get("region", {}).get("startLine")
                if not isinstance(line, int) or line < 1:
                    errs.append(f"{where} region.startLine must be >= 1")
    return errs


CSS = """
:root{--wall:#cdb9a3;--wall-2:#e9ddcf;--wood:#6b4a33;--wood-2:#8a6447;--floor:#b89a80;--glow:#fff6e6;--leaf:#6f7f52;
--ink:#2a2019;--ink-2:rgba(42,32,25,.62);--ink-3:rgba(42,32,25,.38);--glass:rgba(255,250,244,.20);--glass-edge:rgba(255,255,255,.55);
--card:rgba(255,252,248,.52);--shadow:rgba(70,40,20,.22);--me:#e2583a;--good:#1f9a72;--good-bg:rgba(31,154,114,.14);
--bad:#c8452c;--bad-bg:rgba(226,88,58,.14);--warn:#a8670f;--warn-bg:rgba(200,130,20,.15);--solid:#2a2019;--solid-fg:#fbf5ee;
--f-ui:"Onest","Segoe UI",system-ui,sans-serif;--f-num:"Geist Mono",ui-monospace,"Cascadia Mono",monospace;--r-lg:28px;--r-md:18px;--r-pill:999px}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--wall:#2a1f19;--wall-2:#3b2c22;--wood:#1d140e;--wood-2:#33241a;
--floor:#241a14;--glow:#ffb867;--leaf:#2f3a24;--ink:#f6ece2;--ink-2:rgba(246,236,226,.66);--ink-3:rgba(246,236,226,.38);
--glass:rgba(34,24,18,.32);--glass-edge:rgba(255,255,255,.14);--card:rgba(48,36,28,.55);--shadow:rgba(0,0,0,.45);--me:#ff7a55;
--good:#4fd1a1;--bad:#ff8a6a;--warn:#f0b45a;--solid:#f6ece2;--solid-fg:#2a2019;color-scheme:dark}}
:root[data-theme="dark"]{--wall:#2a1f19;--wall-2:#3b2c22;--wood:#1d140e;--wood-2:#33241a;--floor:#241a14;--glow:#ffb867;--leaf:#2f3a24;
--ink:#f6ece2;--ink-2:rgba(246,236,226,.66);--ink-3:rgba(246,236,226,.38);--glass:rgba(34,24,18,.32);--glass-edge:rgba(255,255,255,.14);
--card:rgba(48,36,28,.55);--shadow:rgba(0,0,0,.45);--me:#ff7a55;--good:#4fd1a1;--bad:#ff8a6a;--warn:#f0b45a;--solid:#f6ece2;--solid-fg:#2a2019;color-scheme:dark}
*{box-sizing:border-box}html,body{min-height:100%;margin:0}
body{background:var(--wall);color:var(--ink);font-family:var(--f-ui);font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased}
.num{font-family:var(--f-num);font-variant-numeric:tabular-nums}
.room{position:fixed;inset:0;z-index:0;overflow:hidden;background:radial-gradient(60% 50% at 78% 18%,var(--glow),transparent 70%),
linear-gradient(180deg,var(--wall-2) 0%,var(--wall) 62%,var(--floor) 62.2%,var(--floor) 100%)}
.room i{position:absolute;display:block}
.room .panel{left:0;top:0;width:13%;height:70%;background:repeating-linear-gradient(90deg,var(--wood) 0 18px,var(--wood-2) 18px 22px)}
.room .shelf{right:6%;top:8%;width:30%;height:46%;border-radius:6px;background:linear-gradient(180deg,var(--wood-2),var(--wood))}
.room .safe{right:12%;top:16%;width:18%;height:26%;border-radius:10px;background:linear-gradient(160deg,#7d8790,#4b535a);box-shadow:inset 0 0 0 6px rgba(0,0,0,.18)}
.room .safe::after{content:"";position:absolute;left:38%;top:34%;width:24%;aspect-ratio:1;border-radius:50%;border:4px solid #c9ced2}
.room .lamp{left:26%;top:18%;width:160px;height:160px;border-radius:50%;background:radial-gradient(circle,var(--glow) 0%,transparent 65%)}
.room .plant{right:2%;bottom:14%;width:120px;height:240px;border-radius:60px 60px 20px 20px;background:radial-gradient(ellipse at 50% 30%,var(--leaf),transparent 70%)}
.glass{background:var(--glass);-webkit-backdrop-filter:blur(26px) saturate(150%);backdrop-filter:blur(26px) saturate(150%);
border:1px solid var(--glass-edge);box-shadow:inset 0 1px 0 var(--glass-edge),0 24px 60px -20px var(--shadow)}
.card{background:var(--card);border:1px solid var(--glass-edge);border-radius:var(--r-md);box-shadow:inset 0 1px 0 var(--glass-edge)}
.app{position:relative;z-index:1;max-width:1180px;margin:0 auto;display:flex;flex-direction:column;gap:14px;padding:18px 16px 60px}
.bar{display:flex;align-items:center;gap:12px;padding:7px 8px;border-radius:var(--r-pill);flex-wrap:wrap}
.who{display:flex;align-items:center;gap:10px;font-weight:600;font-size:13px}
.who b{width:30px;height:30px;border-radius:50%;display:grid;place-items:center;background:var(--solid);color:var(--solid-fg);font-size:11px}
.chip{font-size:12px;padding:6px 12px;border-radius:var(--r-pill);background:var(--card);color:var(--ink-2);margin-left:auto}
.stage{border-radius:var(--r-lg);padding:clamp(18px,3vw,30px)}
h1{margin:0 0 4px;font-size:clamp(24px,3.4vw,32px);font-weight:600;letter-spacing:-.025em}
.sub{margin:0 0 18px;color:var(--ink-2);max-width:70ch}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-bottom:16px}
.tile{padding:14px 16px}.tile .lbl{font-size:12px;color:var(--ink-2)}.tile .big{font-size:28px;font-weight:500}
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:13px;min-width:640px}
th{text-align:left;font-weight:500;color:var(--ink-2);font-size:12px;padding:10px}
td{padding:9px 10px;border-top:1px solid var(--glass-edge);vertical-align:top}td.mono{font-family:var(--f-num);font-size:12px;word-break:break-all}
.pill{display:inline-block;font-size:11px;font-weight:600;padding:2px 8px;border-radius:var(--r-pill)}
.sev-critical,.sev-high{background:var(--bad-bg);color:var(--bad)}.sev-medium{background:var(--warn-bg);color:var(--warn)}
.sev-low,.sev-info{background:var(--card);color:var(--ink-2)}.empty{padding:28px;text-align:center;color:var(--good)}
.hint{font-size:11.5px;color:var(--ink-3);margin-top:12px}
"""


def to_html(findings: list[Finding], target: str = "") -> str:
    e = html.escape
    counts = Counter(f.severity for f in findings)
    tiles = "".join(f'<div class="card tile"><div class="lbl">{s}</div><div class="big num">{counts[s]}</div></div>'
                    for s in reversed(SEVERITIES))
    ordered = sorted(findings, key=lambda f: (-RANK[f.severity], f.path, f.line))
    rows = "".join(
        f'<tr><td><span class="pill sev-{f.severity}">{f.severity}</span></td><td>{e(f.rule_id)}</td>'
        f'<td class="mono">{e(f.path)}:{f.line}</td><td class="mono">{e(f.commit[:10] + " " + (f.author_date or "") if f.commit else "")}</td>'
        f'<td class="mono">{e(f.redacted)}</td><td>{e(f.message)}</td></tr>'
        for f in ordered)
    body = (f'<div class="scroll"><table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Commit</th>'
            f'<th>Value (redacted)</th><th>Why</th></tr></thead><tbody>{rows}</tbody></table></div>'
            if findings else '<div class="card empty">No findings.</div>')
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>secretscan report</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Onest:wght@400;500;600&family=Geist+Mono:wght@400;500&display=swap">
<style>{CSS}</style></head><body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="shelf"></i><i class="safe"></i><i class="lamp"></i><i class="plant"></i></div>
<main class="app">
<nav class="bar glass"><span class="who"><b>ss</b>secretscan {e(__version__)}</span><span class="chip">{e(target)}</span></nav>
<section class="stage glass">
<h1>{len(findings)} finding{"" if len(findings) == 1 else "s"}</h1>
<p class="sub">Values are redacted to a known prefix and the last 4 characters. Fingerprints identify a finding without storing it.</p>
<div class="tiles">{tiles}</div>
{body}
<p class="hint">Precision on a synthetic corpus is in the README. Real-world recall on unseen token formats is unknown.</p>
</section></main></body></html>
"""


def render(findings: list[Finding], fmt: str, target: str = "") -> str:
    if fmt == "json":
        return to_json(findings)
    if fmt == "sarif":
        return json.dumps(to_sarif(findings), indent=2) + "\n"
    if fmt == "html":
        return to_html(findings, target)
    return to_text(findings)
