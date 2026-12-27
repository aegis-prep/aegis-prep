# Aegis-Prep

**Local-first, offline CLI that maps static code/IaC patterns to a security-questionnaire starter baseline, with Jidoka Andon-Stop for everything it cannot match.**

B2B AI startups routinely lose weeks answering 100+ row enterprise security questionnaires. Questionnaire-automation tools generally draft answers from policy documents and previous responses rather than from the code itself, and an LLM-drafted `"Yes"` carries no file or line reference a reviewer can check.

**Aegis-Prep** runs 100% locally with zero runtime dependencies. It deterministically analyzes Python ASTs, TypeScript/JavaScript source, Terraform HCL blocks, Dockerfiles, and dependency manifests, references exact file paths, line ranges, and SHA-256 file hashes, masks a limited set of known secret patterns, and compiles a standalone, zero-CDN CISO Evidence Room HTML report.

---

## Live Evidence Room Demos

Inspect zero-CDN, single-file CISO Evidence Room reports generated 100% offline directly on the **[Live Demo Portal](https://aegis-prep.github.io/aegis-prep/)**:

| Demo Report | Target Type | Result (matches / needs human review) | What It Demonstrates |
| --- | --- | --- | --- |
| [Live Portal (`aegis-prep.github.io/aegis-prep`)](https://aegis-prep.github.io/aegis-prep/) | Landing & Demo Hub | 4 snippet-free reports | Zero-CDN architecture overview & quickstart |
| [sample_ai_saas](https://aegis-prep.github.io/aegis-prep/demos/sample-ai-saas.html) | Self-Authored Synthetic Fixture (19-row CSV, a verbatim subset of the built-in baseline) | **11 PATTERN FOUND / 8 ANDON_STOP** | MCP schemas/annotations, Terraform KMS/TLS/S3/RDS, non-root Dockerfile, 1 synthetic hardcoded-credential match (1 value masked), plus honest `ANDON_STOP` on `AP-01` (contractual retention), `AP-02` (mixed SDKs), and `AP-09` (negative exec check always halts) |
| [modelcontextprotocol/servers](https://aegis-prep.github.io/aegis-prep/demos/mcp-servers.html) | Public OSS snapshot · `aeb33c4a7f97` (30-Q baseline) | **4 PATTERN FOUND / 26 ANDON_STOP** | 533 files (309 non-prod isolated), 150 facts, 4 distinct known-SDK packages (16 manifest entries; 48 unclassified); matches `AP-03`, `AP-07` (73/73 tool registrations have an input schema), `AP-08` (73/73 tool registrations), `AP-17` (7 Dockerfiles) while halting `AP-18` on floating `uv:python3.12-bookworm-slim` tags |
| [assafelovic/gpt-researcher](https://aegis-prep.github.io/aegis-prep/demos/gpt-researcher.html) | Public OSS snapshot · `972de01cdb27` (30-Q baseline) | **0 PATTERN FOUND / 30 ANDON_STOP** | 949 files (494 non-prod isolated, 3 large & 58 binary skipped, 52 truncated lines), 112 facts, 12 distinct known-SDK packages (21 manifest entries; 222 unclassified); halts all 30 controls including `AP-03` (an unlisted `langchain_aws` import), `AP-04` (env literal fallback & truncated lines), `AP-20` (SG-creating remote Terraform module), mixed LLM routing & floating `node:slim` tags |
| [openai/openai-agents-python](https://aegis-prep.github.io/aegis-prep/demos/openai-agents-python.html) | Public OSS snapshot · `a5c9c90380be` (30-Q baseline) | **2 PATTERN FOUND / 28 ANDON_STOP** | 1,817 files (1,454 non-prod isolated, 9 binary & 1 symlink skipped), 125 facts, 7 distinct known-SDK packages (7 manifest entries; 59 unclassified); matches `AP-03`, `AP-04` and halts 28/30 controls honestly |

> The three open-source reports are unaffiliated, automated pattern scans of public commits. They are not security assessments, are not vulnerability reports (items flagged as risk are unverified static pattern matches), and imply no endorsement. Names are trademarks of their owners.

---

## Design Principles

- **100% Offline, Zero Network Calls**: Python 3.11+ standard library only (`dependencies = []`) with zero network imports (`urllib`, `socket`, `http.client` are not imported anywhere in `aegis_prep/`). Raw source files never leave your machine.
- **Jidoka Andon-Stop Discipline**: Borrowed from Toyota Production System quality engineering. Aegis-Prep marks `PATTERN FOUND IN CODE` **only** when a built-in starter question ID and wording match heuristic name/pattern rules across all checked production code/IaC resources without blocking risk or unresolved findings (see [`KNOWN_LIMITATIONS.md`](https://github.com/aegis-prep/aegis-prep/blob/main/KNOWN_LIMITATIONS.md) for documented static-analysis boundaries). Missing evidence, risk or unresolved findings (hardcoded secret, non-empty secret env fallback, `shell=True`, insecure/unresolved `jwt.decode`, root container, unpinned base image, unencrypted DB/storage, mixed commercial/cloud AI SDKs, or parse failures), custom CSV questions, or external/legal attestations halt cleanly as `ANDON_STOP` (`[HUMAN ACTION REQUIRED]`).
- **Non-Production Path Isolation**: Files under `tests/`, `test/`, `__tests__/`, `integration_tests/`, `unit_tests/`, `testing/`, `test_utils/`, `test-utils/`, `testdata/`, `spec/`, `specs/`, `e2e/`, `cypress/`, `playwright/`, `.storybook/`, `.devcontainer/`, `examples/`, `example/`, `samples/`, `sample/`, `demo/`, `demos/`, `tutorials/`, `cookbook/`, `notebooks/`, `playground/`, `poc/`, `quickstart/`, `docs/`, `doc/`, `evals/`, `eval/`, `benchmarks/`, `benchmark/`, `mocks/`, `mock/`, `__mocks__/`, `stubs/`, `snapshots/`, `__snapshots__/`, `fixtures/`, `fixture/`, `__fixtures__/`, `vendor/`, `third_party/`, `site-packages/`, `bower_components/`, `virtualenv/`, `.agents/`, `.venv*`, or `test_*.py` / `tests.py` / `test.py` / `*_test.py` / `*_tests.py` / `conftest.py` / `*.test.{ts,tsx,js,jsx,mjs,cjs}` / `*.spec.{ts,tsx,js,jsx,mjs,cjs}` / `*.stories.*` / `*.e2e.*` / `*.cy.*` / `*.mock.*` / `*.fixture.*` / `*.bench.*` / `*.d.ts` / `*.md` / `*.mdx` / `*.rst` remain hashed in `manifest_sha256` and scanned for risk findings (labeled `non_production: true`; non-production `tls_verification_disabled`, `insecure_jwt_verification`, and non-production Dockerfile `USER`/tag issues do not block production `AP-13`/`AP-17`/`AP-18`/`AP-21`), but **never** earn positive production `PATTERN FOUND IN CODE` results. (`scripts/`, `tools/`, `templates/`, `out/`, and `sandbox/` are treated as production code; see [`KNOWN_LIMITATIONS.md`](https://github.com/aegis-prep/aegis-prep/blob/main/KNOWN_LIMITATIONS.md).)
- **Snippet-Free by Default & Print/PDF Export**: Default output omits source code snippets from both `evidence_room_report.html` and `scan_facts.json`, keeping only structured summaries, file/line references, and SHA-256 hashes. `manifest_sha256` is computed over all scanned files, while `scan_facts.json` `file_hashes` lists cited files only by default (pass `--full-manifest` to include all scanned file hashes). `scan_facts.json` includes a top-level `disclaimer` and `review_required: true` on every item; Copy Response and CSV export (`aegis_prep_draft_triage.csv`) prefix every draft with `[DRAFT - static pattern match only; review before sending]`. Pass **`--include-snippets`** when you explicitly want masked code snippets embedded for internal review, alongside `/` search, RFC-4180 CSV export, and `@media print` PDF export.
- **Best-Effort Secret Masking (Limited Pattern Set; Not a Secret Scanner)**: Extracted snippets (when `--include-snippets` is passed) and summaries pass through `aegis_prep/redactor.py` (`****REDACTED****`), covering OpenAI, Anthropic, Google, AWS (`AKIA`/`ASIA` + SigV4 `X-Amz-Security-Token`/`X-Amz-Signature`), GitHub, GitLab, Slack, Stripe, SendGrid, npm, Azure Storage `AccountKey`, Google OAuth (`GOCSPX-`), DigitalOcean (`dop_v1_`), HuggingFace, Tavily, Groq, xAI, PEM private keys, JWTs, Bearer/Basic tokens, connection strings, and `.env`/config credential assignments, plus broad key-name masking on snippet context lines. Reports distinguish **hardcoded-credential pattern matches** (`hardcoded_secrets_detected`) from **values masked in snippet windows** (`total_redactions_applied`, which intentionally masks broad secret-like shapes including URLs or placeholders). **Undetected secrets may still remain in `--include-snippets` output; Aegis-Prep does not replace dedicated secret scanners (e.g. Gitleaks or TruffleHog).**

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

- `dist/scan_facts.json` — Top-level `disclaimer`, deterministic repository manifest SHA-256, Git metadata, detected third-party SDKs, facts, and per-question results (`review_required: true`).
- `dist/evidence_room_report.html` — Zero-CDN, single-file CISO Evidence Room report.

### 3. Scan any local repository with the built-in 30-question AI/SaaS starter baseline

```bash
# Default scan (omits all source code snippets from both HTML and scan_facts.json)
uv run python -m aegis_prep scan --repo /path/to/your-repo --out ./dist

# Internal review report (explicitly embeds redacted code snippets)
uv run python -m aegis_prep scan --repo /path/to/your-repo --out ./dist --include-snippets
```

### Exit Codes & `--fail-on` CI Gating

| Exit Code | Meaning | When Triggered |
| --- | --- | --- |
| `0` | Scan completed cleanly | Default (`--fail-on none`), or no gated condition triggered |
| `1` | `ANDON_STOP` present | Only with `--fail-on andon` when no `risk` finding exists and >= 1 question halted. **Note:** On the built-in 30-question baseline, human-attestation items (e.g., `AP-01`, `AP-09`, `AP-28`) always halt, so `--fail-on andon` always exits `1`; use **`--fail-on risk`** in CI to gate on detected risk findings |
| `2` | Risk finding detected | With `--fail-on risk` (recommended for CI) or `--fail-on andon` when >= 1 `signal="risk"` fact is extracted |
| `3` | Input or usage error | Missing/invalid CLI arguments, bad `--fail-on` value, unreadable/missing `--repo` path, empty `--repo ""` argument, or header-only CSV, failed `--trust-git`, or refused symlink `--out`. An existing but empty directory is scanned normally and exits `0`. |

---

## Scope & Limitations

- **Heuristic Static Pattern Matching Only**: Aegis-Prep is **not an audit, security certification, or legal guarantee**. Every draft response must be reviewed by a qualified engineer or security owner before sending externally.
- **Supported Analyzers & Cloud Scope**: Python (`ast`), JavaScript/TypeScript (lexical/regex patterns), Terraform `resource` blocks (HCL comment-stripped), Dockerfiles / Containerfiles, and 3 dependency manifests (`requirements.txt`, `pyproject.toml`, `package.json`). Positive evidence for application-layer TLS (`AP-13`) is Python-only except Express `helmet()` (insecure Node settings such as `rejectUnauthorized: false` also halt it); JWT/OAuth2 (`AP-21`) and RBAC (`AP-22`) checks are Python-only. Terraform checks target AWS resources (GCP covers KMS key rotation only; Azure resources are not evaluated and halt relevant IaC rules). Other languages, Helm/K8s manifests, CloudFormation, `.tf.json`, and runtime cloud console settings are out of scope in v0.1.2 (see [`KNOWN_LIMITATIONS.md`](https://github.com/aegis-prep/aegis-prep/blob/main/KNOWN_LIMITATIONS.md)).
- **Scan Coverage**: Every HTML report and `scan_facts.json` (schema `2.1.0`) records counts of scanned files, isolated non-production files, skipped files exceeding 2 MiB, skipped binary/undecodable UTF-16 files (valid BOM UTF-16 files are decoded and scanned), parse-failed files, truncated lines (>20,000 chars), unreadable files/directories, excluded directories, and Git tracking status (by default Aegis-Prep never invokes `git` on target repositories; pass `--trust-git` on trusted repositories to enable hardened `git` dirty checks and exclude untracked/ignored files from positive matches).
- **Custom Questionnaires & Partial Coverage**: Passing `--questions custom.csv` always halts non-built-in questions as `ANDON_STOP` (attaching potentially related detected facts as reference only), because automated matching is restricted to exact built-in starter question IDs and wording. Partial coverage on `AP-07`, `AP-08`, and `AP-12` also halts, and `AP-09` (absence of dangerous execution) always halts for human review. The CSV must be UTF-8 (in Excel: *Save As → CSV UTF-8*) with a header row that contains a `question` column (see `fixtures/buyer_questionnaire.csv`); other encodings exit `3`.

---

## What Static Analysis Checks vs. What Always Halts (`ANDON_STOP`)

| Static pattern checks (can reach `PATTERN FOUND IN CODE` unless marked reference-only) | Always Halts as `ANDON_STOP` (`[HUMAN ACTION REQUIRED]`) |
| --- | --- |
| **LLM / AI SDK Detection**: OpenAI / OpenAI-compatible SDKs, Anthropic, Vertex AI (`vertexai=True`), AWS Bedrock, Azure OpenAI, LangChain/LiteLLM, and per-call `store=False` / `store=True` flags (reference facts only; data retention & training opt-out always halt as `ANDON_STOP`) | **External Certifications & Retention Contracts**: SOC 2 Type II, ISO/IEC 27001, HIPAA, PCI-DSS, FedRAMP, provider retention/training policies |
| **Agent & MCP Boundaries (Python & TS/JS)**: `registerTool` / `@server.tool`, `inputSchema` / typed Python signatures, `readOnlyHint` / `destructiveHint` (camelCase & snake_case), plus AST/static scan for `eval`/`exec`/`subprocess`/`child_process` (reference facts only) | **Third-Party Security Testing**: Penetration tests, adversarial AI red-teaming reports |
| **IaC & Encryption**: Terraform KMS keys & rotation (`enable_key_rotation`), S3/RDS encryption at rest, S3 Public Access Blocks, TLS 1.2/1.3 & `aws:SecureTransport`, CloudWatch retention, DB backups/S3 versioning, Security Group ingress checks | **Legal & Vendor Contracts**: Executed DPAs, Zero Data Retention contractual addenda, BAAs, cyber insurance |
| **Containers & App Controls**: Multi-stage-aware Dockerfile pinned version tags/digests (flags `:latest` & floating tags like `node:slim`), non-root `USER`, JWT/OAuth2 auth, RBAC guards, HTTPS/HSTS middleware, plus `HEALTHCHECK` and audit loggers (reference facts only) | **Operational Governance**: Incident Response SLAs, BCDR failover drills, quarterly access reviews, HR offboarding, Right-to-Erasure runbooks, HITL approval workflows |
| **Detected Third-Party SDKs & Secret Hygiene**: Dependency manifest discovery (`requirements.txt`, `pyproject.toml`, `package.json`) + `****REDACTED****` credential scanning | **Conflicting Risk Findings**: Any hardcoded secret, `store=True`, root container, floating base image, or unsafe `subprocess` blocks a `PATTERN FOUND IN CODE` result |

---

## Development & Verification

```bash
uv run --locked pytest -v
```

`tests/` and `fixtures/` intentionally include synthetic secret values to test the secret detector and redactor. Self-scanning this repository will report those entries, but none of them are real credentials.

---

## License

Copyright 2026 Aegis-Prep Maintainers.

Apache License 2.0 — see [LICENSE](https://github.com/aegis-prep/aegis-prep/blob/main/LICENSE).
