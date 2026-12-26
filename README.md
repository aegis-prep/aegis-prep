# Aegis-Prep

**Local-first, offline CLI that maps static code/IaC patterns to a security-questionnaire starter baseline, with Jidoka Andon-Stop for everything it cannot match.**

B2B AI startups routinely lose weeks answering 100+ row enterprise security questionnaires. Existing "AI questionnaire SaaS" tools often force a difficult trade-off: upload proprietary source code to a third-party cloud, or rely on an LLM to draft unverified `"Yes"` answers without code citations.

**Aegis-Prep** runs 100% locally with zero runtime dependencies. It deterministically analyzes Python ASTs, TypeScript/JavaScript source, Terraform HCL blocks, Dockerfiles, and dependency manifests, references exact file paths, line ranges, and SHA-256 file hashes, masks a limited set of known secret patterns, and compiles a standalone, zero-CDN CISO Evidence Room HTML report.

---

## Live Evidence Room Demos

Inspect zero-CDN, single-file CISO Evidence Room reports generated 100% offline directly on the **[Live Demo Portal](https://aegis-prep.github.io/aegis-prep/)**:

| Demo Report | Target Type | Offline Verdict | What It Demonstrates |
| --- | --- | --- | --- |
| [Live Portal (`aegis-prep.github.io/aegis-prep`)](https://aegis-prep.github.io/aegis-prep/) | Landing & Demo Hub | 4 snippet-free reports | Zero-CDN architecture overview & quickstart |
| [sample_ai_saas](https://aegis-prep.github.io/aegis-prep/demos/sample-ai-saas.html) | Self-Authored Synthetic Fixture (19-Q CSV) | **11 PATTERN FOUND / 8 ANDON_STOP** | MCP schemas/annotations, Terraform KMS/TLS/S3/RDS, non-root Dockerfile, synthetic key masking (`****REDACTED****`), plus honest `ANDON_STOP` on `AP-01` (contractual retention), `AP-02` (mixed SDKs), and `AP-09` (negative exec check always halts) |
| [modelcontextprotocol/servers](https://aegis-prep.github.io/aegis-prep/demos/mcp-servers.html) | Live OSS · `aeb33c4a7f97` (30-Q baseline) | **3 PATTERN FOUND / 27 ANDON_STOP** | 533 files (309 non-prod isolated), 157 facts, 16 SDK entries; matches `AP-03`, `AP-17`, `AP-18` while halting `AP-07` (38/79 tools) & `AP-08` (48/79 tools) on partial coverage |
| [assafelovic/gpt-researcher](https://aegis-prep.github.io/aegis-prep/demos/gpt-researcher.html) | Live OSS · `972de01cdb27` (30-Q baseline) | **1 PATTERN FOUND / 29 ANDON_STOP** | 949 files (484 non-prod isolated, 3 large & 58 binary skipped), 59 facts, 21 SDK entries, 3 presigned URL signatures masked; matches `AP-04` while halting `AP-03` (unlisted `langchain_aws` import), mixed LLM routing & floating `node:slim` tags |
| [openai/openai-agents-python](https://aegis-prep.github.io/aegis-prep/demos/openai-agents-python.html) | Live OSS · `a5c9c90380be` (30-Q baseline) | **2 PATTERN FOUND / 28 ANDON_STOP** | 1,817 files (1,448 non-prod isolated, 9 binary & 1 symlink skipped), 92 facts, 7 SDK entries; matches `AP-03`, `AP-04` and halts 28/30 controls honestly |

---

## Design Principles

- **100% Offline, Zero Network Calls**: Python 3.11+ standard library only (`dependencies = []`) with zero network imports (`urllib`, `socket`, `http.client` are not imported anywhere in `aegis_prep/`). Raw source files never leave your machine.
- **Jidoka Andon-Stop Discipline**: Borrowed from Toyota Production System quality engineering. Aegis-Prep marks `PATTERN FOUND IN CODE` **only** when a built-in starter question ID and wording match an explicit static rule backed by production code/IaC patterns without blocking risk findings. Missing evidence, risk findings (hardcoded secret, `shell=True`, insecure `jwt.decode`, root container, unpinned base image, unencrypted DB, or mixed commercial/cloud AI SDKs), custom CSV questions, or external/legal attestations halt cleanly as `ANDON_STOP` (`[HUMAN ACTION REQUIRED]`).
- **Non-Production Path Isolation**: Files under `tests/`, `__tests__/`, `integration_tests/`, `examples/`, `docs/`, `evals/`, `fixtures/`, or `*.test.*` / `test_*.py` remain hashed in `manifest_sha256` and scanned for risk findings (leaked high-confidence provider credentials, dangerous execution, root containers, open security groups — labeled `non_production: true`), but **never** earn positive production `PATTERN FOUND IN CODE` verdicts.
- **Snippet-Free by Default & Print/PDF Export**: Default output omits source code snippets from both `evidence_room_report.html` and `scan_facts.json`, keeping only structured summaries, file/line references, and SHA-256 hashes. `manifest_sha256` is computed over all scanned files, while `scan_facts.json` `file_hashes` lists cited files only by default (pass `--full-manifest` to include all scanned file hashes). Pass **`--include-snippets`** when you explicitly want masked code snippets embedded for internal review, alongside `/` search, RFC-4180 CSV export, and `@media print` PDF export.
- **Best-Effort Secret Masking (Limited Pattern Set; Not a Secret Scanner)**: Extracted snippets (when `--include-snippets` is passed) and summaries pass through `aegis_prep/redactor.py` (`****REDACTED****`), covering OpenAI, Anthropic, Google, AWS (`AKIA`/`ASIA` + SigV4 `X-Amz-Security-Token`/`X-Amz-Signature`), GitHub, GitLab, Slack, Stripe, SendGrid, npm, Azure Storage `AccountKey`, Google OAuth (`GOCSPX-`), DigitalOcean (`dop_v1_`), HuggingFace, Tavily, Groq, xAI, PEM private keys, JWTs, Bearer/Basic tokens, connection strings, and `.env`/config credential assignments, plus broad key-name masking on snippet context lines. **Undetected secrets may still remain in `--include-snippets` output; Aegis-Prep does not replace dedicated secret scanners (e.g. Gitleaks or TruffleHog).**

---

## Install

Run directly without installing via [`uvx`](https://docs.astral.sh/uv/guides/tools/):

```bash
uvx aegis-prep scan --repo /path/to/your-repo --out ./aegis-out
```

Or install globally with `pipx` or `pip`:

```bash
pipx install aegis-prep
# or
pip install aegis-prep
```

The only official PyPI project is `aegis-prep` (https://pypi.org/project/aegis-prep/). Releases are built and uploaded by this repository's `publish.yml` workflow through PyPI Trusted Publishing, with attestations.

## Quick Start (From Source & Reference Fixture)

### 1. Clone the repository

```bash
git clone https://github.com/aegis-prep/aegis-prep.git
cd aegis-prep
```

### 2. Run a scan against the included reference AI SaaS fixture

`uv run` automatically creates an isolated environment from `uv.lock`:

```bash
uv run python -m aegis_prep scan \
  --repo ./fixtures/sample_ai_saas \
  --questions ./fixtures/buyer_questionnaire.csv \
  --out ./dist
```

Output artifacts in `./dist`:

- `dist/scan_facts.json` — Deterministic repository manifest SHA-256, Git metadata, detected third-party SDKs, facts, and per-question verdicts.
- `dist/evidence_room_report.html` — Zero-CDN, single-file CISO Evidence Room report.

### 3. Scan any local repository with the built-in 30-question AI/SaaS starter baseline

```bash
# Default scan (omits all source code snippets from both HTML and scan_facts.json)
uv run python -m aegis_prep scan --repo /path/to/your-repo --out ./dist

# Internal review report (explicitly embeds redacted code snippets)
uv run python -m aegis_prep scan --repo /path/to/your-repo --out ./dist --include-snippets
```

---

## Scope & Limitations

- **Heuristic Static Pattern Matching Only**: Aegis-Prep is **not an audit, security certification, or legal guarantee**. Every draft response must be reviewed by a qualified engineer or security owner before sending externally.
- **Supported Analyzers**: Python (`ast`), JavaScript/TypeScript (lexical/regex patterns), Terraform `resource` blocks (HCL comment-stripped), Dockerfiles, and 3 dependency manifests (`requirements.txt`, `pyproject.toml`, `package.json`). Other languages, Helm/K8s manifests, CloudFormation, and runtime cloud console settings are out of scope in v0.1.1.
- **Scan Coverage**: Every HTML report and `scan_facts.json` records exact counts of scanned files, isolated non-production files, skipped files exceeding 2 MiB, skipped binary/UTF-16 files, Python files that failed AST parsing, and Git tracking status (by default Aegis-Prep never invokes `git` on target repositories; pass `--trust-git` on trusted repositories to enable hardened `git` dirty checks and exclude untracked/ignored files from positive matches).
- **Custom Questionnaires & Partial Coverage**: Passing `--questions custom.csv` always halts non-built-in questions as `ANDON_STOP` (attaching potentially related detected facts as reference only), because automated matching is restricted to exact built-in starter question IDs and wording. Partial coverage on `AP-07`, `AP-08`, and `AP-12` also halts, and `AP-09` (absence of dangerous execution) always halts for human review.

---

## What Static Analysis Checks vs. What Always Halts (`ANDON_STOP`)

| Deterministic Static Pattern Check (`PATTERN FOUND IN CODE` when matched) | Always Halts as `ANDON_STOP` (`[HUMAN ACTION REQUIRED]`) |
| --- | --- |
| **LLM / AI SDK Detection**: OpenAI / OpenAI-compatible SDKs, Anthropic, Vertex AI (`vertexai=True`), AWS Bedrock, Azure OpenAI, LangChain/LiteLLM, and per-call `store=False` / `store=True` flags (data retention & training opt-out always halt as `ANDON_STOP`) | **External Certifications & Retention Contracts**: SOC 2 Type II, ISO/IEC 27001, HIPAA, PCI-DSS, FedRAMP, provider retention/training policies |
| **Agent & MCP Boundaries (Python & TS/JS)**: `registerTool` / `@server.tool`, `inputSchema`, `readOnlyHint` / `destructiveHint` (camelCase & snake_case), AST/static scan for `eval`/`exec`/`subprocess`/`child_process` | **Third-Party Security Testing**: Penetration tests, adversarial AI red-teaming reports |
| **IaC & Encryption**: Terraform KMS keys & rotation (`enable_key_rotation`), S3/RDS encryption at rest, S3 Public Access Blocks, TLS 1.2/1.3 & `aws:SecureTransport`, CloudWatch retention, DB backups/S3 versioning, Security Group ingress checks | **Legal & Vendor Contracts**: Executed DPAs, Zero Data Retention contractual addenda, BAAs, cyber insurance |
| **Containers & App Controls**: Multi-stage-aware Dockerfile pinned version tags/digests (flags `:latest` & floating tags like `node:slim`), non-root `USER`, `HEALTHCHECK`, JWT/OAuth2 auth, RBAC guards, HTTPS/HSTS middleware, audit loggers | **Operational Governance**: Incident Response SLAs, BCDR failover drills, quarterly access reviews, HR offboarding, Right-to-Erasure runbooks, HITL approval workflows |
| **Detected Third-Party SDKs & Secret Hygiene**: Dependency manifest discovery (`requirements.txt`, `pyproject.toml`, `package.json`) + `****REDACTED****` credential scanning | **Conflicting Risk Findings**: Any hardcoded secret, `store=True`, root container, floating base image, or unsafe `subprocess` blocks verification |

---

## Development & Verification

```bash
uv run --locked pytest -v
```

`tests/` and `fixtures/` intentionally include synthetic secret values to test the secret detector and redactor. Self-scanning this repository will report those entries, but none of them are real credentials.

---

## License

Apache License 2.0 — see [LICENSE](https://github.com/aegis-prep/aegis-prep/blob/main/LICENSE).
