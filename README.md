# secretscan

A secret scanner for source code and git history that tells you how often it is wrong.

Every rule has a validator behind its regex (a checksum, a decode, a nearby-secret check, a placeholder test), and the repo ships a labelled synthetic corpus that measures precision and recall per rule against a naive regex-only baseline. Values are redacted in every output format, and the baseline file stores fingerprints, never values.

```mermaid
flowchart LR
    A[Working tree<br/>git ls-files] --> D
    B[History<br/>git log -p --all] --> D
    C[Staged<br/>git show :path] --> D
    D[Regex candidates] --> E[Validators<br/>CRC32, JWT decode,<br/>AWS pair, PEM body]
    E --> F[FP controls<br/>placeholders, env refs,<br/>hash context, UUIDs,<br/>blobs, lockfiles]
    F --> G[Severity<br/>fixture paths downgraded]
    G --> H[Allowlist<br/>inline + baseline]
    H --> I[Report<br/>text / JSON / SARIF / HTML<br/>values redacted]
```

## Rules

| Rule | Matches | Validator | Severity |
|---|---|---|---|
| `github-token` | `ghp_ gho_ ghu_ ghs_ ghr_` + 36 | CRC32 of the 30 random chars, base62, must equal the last 6 | critical |
| `github-token` | `github_pat_` 22 + `_` + 59 | structure and entropy only (no public checksum) | high |
| `aws-access-key` | `AKIA` / `ASIA` + 16 | a 40-char secret within 5 lines | critical; low with no secret |
| `slack-token` | `xoxb- xoxp- xoxa- xoxr- xoxs-`, incoming webhooks | exact segment shapes | high |
| `stripe-key` | `sk_live_ rk_live_ sk_test_ rk_test_` | length, entropy, placeholder | critical / high; test keys low |
| `google-api-key` | `AIza` + 35 | entropy, placeholder | high |
| `private-key` | `-----BEGIN ... PRIVATE KEY-----` | a base64 body must follow (also inside one escaped string) | high |
| `jwt` | `eyJ...eyJ...sig` | header and payload decode to JSON, known `alg`, signature length | medium; `alg: none` low |
| `generic-credential` | `password= secret: api_key= token=` and friends | not a placeholder, env reference, variable, number, call, UUID; key name not `*_type`, `*_url`, `max_*`... | medium |
| `high-entropy` | 20 to 120 char tokens | normalized Shannon entropy per charset (hex / base64) >= 0.82, tuned on the corpus | medium |

False-positive controls shared by the rules:

- placeholders and examples (`xxxx`, `changeme`, `<your-key>`, `example`, low character variety)
- hash-like contexts (`integrity=`, `sha256`, `checksum`, `commit`, `h1:`), lockfiles, UUIDs, wrapped base64 blobs, `data:` URIs, paths, camelCase identifiers, minified files (entropy rule only)
- test fixture paths (`tests/`, `fixtures/`, `__tests__/`, `*.test.js`, `test_*.py`) drop two severity levels
- inline `# secretscan:allow` on the line, and `.secretscan-baseline.json` with fingerprints (`sha256(rule, path, value)`, truncated); no values are stored

## Usage

```bash
pip install .            # Python 3.11+, no dependencies

secretscan scan .                        # working tree (honours .gitignore inside a repo)
secretscan history .                     # every added line in every commit on every branch
secretscan staged                        # what the next commit will contain
secretscan scan . -f sarif -o out.sarif  # also: -f json, -f html
secretscan baseline .                    # accept current findings into .secretscan-baseline.json
secretscan eval --tune                   # reproduce the numbers below
secretscan corpus corpus_out --seed 1    # write the synthetic corpus to look at it
```

Exit code is 1 when a finding is at or above `--fail-on` (default `medium`), 2 on a git error. `--min-severity` hides lower findings.

Example (fake values from the corpus, redacted as the tool prints them):

```text
CRITICAL github-token       src/app/settings.py:14  ghp_****...a1B2
CRITICAL aws-access-key     deploy/app.yaml:9  AKIA****...Q7XZ
HIGH     google-api-key     config/web.ini:10  AIza****...fY6p
MEDIUM   generic-credential config/db.ini:9  ****...artz
LOW      stripe-key         tests/fixtures/pay.json:9  sk_test_****...6v16

5 findings (2 critical, 1 high, 1 medium, 1 low)
```

History findings add the commit and author date: `cfg.py:2 @ 3f9c1a2b7d (2026-11-30T10:12:00+00:00)`. A secret that appears in several commits is reported once, at the oldest commit that added it.

### pre-commit

```yaml
repos:
  - repo: https://github.com/chasebuilds/secretscan
    rev: v0.1.0
    hooks:
      - id: secretscan
```

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v7
    with:
      fetch-depth: 0            # needed for history: true
  - uses: chasebuilds/secretscan@v0.1.0
    with:
      history: "true"
      fail-on: medium
```

The composite action writes `secretscan.sarif`, uploads it to code scanning with `github/codeql-action/upload-sarif`, then fails the job if the scan did.

## Evaluation

`secretscan eval --tune` builds a corpus per seed: about 300 files of Python, JS, TS, Go, Java, Ruby, shell, YAML, JSON, INI, TOML, properties, `.env` samples, Terraform, Markdown, lockfiles (npm, yarn, poetry, Cargo, go.sum), minified JS, wrapped base64 blobs, CSS data URIs and test fixtures. About 90 fake secrets are planted per seed at known lines, among about 800 near-misses: bad-checksum GitHub tokens, the AWS docs example key, key IDs with no secret, Stripe test keys, placeholders, PEM headers with no body, JWT-shaped pagination cursors, `alg: none` JWTs, env references, variables, numeric config, UUIDs, git SHAs, sha256 digests, Docker digests, build IDs, long identifiers, paths, allowlisted lines.

A finding at `medium` or above counts as a prediction. It is a true positive when its file and line match a planted secret. Recall counts a planted secret as found if any rule hit it. The naive baseline runs the same regexes and the same entropy threshold with every validator and FP control turned off.

The entropy threshold was picked on seed 0 (best F1, ties go stricter); the table is seeds 1 to 5.

| Rule / kind | Precision (secretscan) | Precision (naive regex) | Recall (secretscan) | Recall (naive) |
|---|---|---|---|---|
| github-token | 100.0% (0 FP) | 12.4% (319 FP) | 100.0% | 100.0% |
| aws-access-key | 95.1% (2 FP) | 18.0% (178 FP) | 100.0% | 100.0% |
| slack-token | 100.0% (0 FP) | 32.9% (116 FP) | 100.0% | 100.0% |
| stripe-key | 100.0% (0 FP) | 15.8% (324 FP) | 100.0% | 100.0% |
| google-api-key | 100.0% (0 FP) | 28.3% (114 FP) | 100.0% | 100.0% |
| private-key | 100.0% (0 FP) | 35.3% (112 FP) | 100.0% | 100.0% |
| jwt | 100.0% (0 FP) | 11.4% (312 FP) | 100.0% | 100.0% |
| generic-credential | 100.0% (0 FP) | 13.5% (569 FP) | 100.0% | 100.0% |
| high-entropy | 84.4% (94 FP) | 12.4% (3673 FP) | 100.0% | 100.0% |
| **overall** | **90.4%** (96 FP) | **14.3%** (5717 FP) | **100.0%** | **100.0%** |

451 planted secrets over 5 seeds. The validators cut false positives from 5717 to 96 at no recall cost on this corpus. The remaining errors are random build IDs (the entropy rule cannot tell them from keys) and AWS key IDs that sit near an unrelated 40-char secret.

Recall on token formats no rule knows about, 40 tokens each, assigned once to a keyword name (`SERVICE_TOKEN`) and once to a neutral one (`UPSTREAM`):

| Unseen format | Recall, keyword name | Recall, neutral name |
|---|---|---|
| npm | 100.0% | 97.5% |
| openai-project | 100.0% | 100.0% |
| twilio | 100.0% | 0.0% |
| gitlab | 100.0% | 92.5% |
| digitalocean | 100.0% | 0.0% |

## Limits

- **The corpus is synthetic.** The generator and the rules have the same author, so the near-misses are the ones the author thought of, and the 100% figures say the validators do what they were built to do, not that they generalise. Seeds 1 to 5 are held out from tuning but come from the same generator. Real-world recall on unseen token formats is unknown; the probe above is one small hint, and it shows hex secrets under neutral names are missed.
- Fine-grained `github_pat_` tokens are checked for structure only. AWS, Slack, Stripe and Google have no public checksum, so those validators check shape, entropy and context.
- Nothing is verified against a provider. A finding means "shaped like a live secret", not "live".
- History scanning reads added lines only, so a secret split across a hunk boundary or added by a merge resolution can be missed. Binary files and files over 2 MB are skipped.
- The entropy rule flags random IDs (build IDs, nonces) and skips minified files and lockfiles entirely.
- Normalized entropy favours short strings, which is why a stricter threshold lowered precision in the sweep.

## Development

```bash
pip install -e ".[dev]"
ruff check .
pytest -q
```

Tests generate every token at run time from a seed, and the corpus marks every file `FAKE TEST VALUES`. No literal token-shaped string is committed, so push protection has nothing to block.

MIT licensed.

## Related projects

- [pii-scan](https://github.com/chasebuilds/pii-scan): the personal-data counterpart (cards, SSNs, IBANs, routing numbers) with masking and redacted copies.
