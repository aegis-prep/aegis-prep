# Aegis-Prep

**Local-first, zero-code-retention B2B security questionnaire verification engine with Jidoka Andon-Stop controls.**

B2B AI startups routinely lose weeks answering 100+ row enterprise security questionnaires (CAIQ v4, SIG, AI/Agent addenda). Existing "AI questionnaire SaaS" tools force an unacceptable trade-off: upload proprietary source code to a third-party cloud, or let an LLM hallucinate confident `"Yes"` answers that create contractual liability.

**Aegis-Prep** runs 100% locally with zero runtime dependencies. It deterministically analyzes Python ASTs, TypeScript/JavaScript source, Terraform HCL blocks, Dockerfiles, and dependency manifests, anchors every claim to exact file paths, line ranges, and SHA-256 hashes, scrubs secrets automatically, and compiles a standalone, zero-CDN CISO Evidence Room HTML report.

---

## Live Evidence Room Demos

Inspect zero-CDN, single-file CISO Evidence Room reports generated 100% offline with `--offline` directly on the **[Live Demo Portal](https://aegis-prep.github.io/aegis-prep/)**:

| Demo Report | Target Type | Offline Verdict | What It Demonstrates |
| --- | --- | --- | --- |
| [Live Portal (`aegis-prep.github.io/aegis-prep`)](https://aegis-prep.github.io/aegis-prep/) | Landing & Demo Hub | 4 interactive dossiers | Zero-CDN architecture overview & 3-line quickstart |
| [sample_ai_saas](https://aegis-prep.github.io/aegis-prep/demos/sample-ai-saas.html) | Reference Full-Stack AI SaaS (19-Q CSV) | **14 VERIFIED / 5 ANDON_STOP** | OpenAI ZDR/`store=False`, Bedrock, Vertex AI, MCP schemas, Terraform KMS/TLS/S3, and synthetic key redaction (`****REDACTED****`) |
| [modelcontextprotocol/servers](https://aegis-prep.github.io/aegis-prep/demos/mcp-servers.html) | Live OSS · TS + Python MCP Servers (30-Q) | **5 VERIFIED / 25 ANDON_STOP** | 41 production `inputSchema` tools, 45 `readOnlyHint`/`destructiveHint` annotations, 7 non-root Dockerfiles, 16 MCP manifests |
| [assafelovic/gpt-researcher](https://aegis-prep.github.io/aegis-prep/demos/gpt-researcher.html) | Live OSS · FastAPI + Multi-LLM + Terraform (30-Q) | **2 VERIFIED / 28 ANDON_STOP** | Verifies subprocessors & VPC SG while halting on mixed commercial/enterprise LLM routing (`AI-02`), floating `node:slim` tags, and AWS SigV4 URL secret redaction |
| [openai/openai-agents-python](https://aegis-prep.github.io/aegis-prep/demos/openai-agents-python.html) | Live OSS · Pure Python SDK (30-Q) | **1 VERIFIED / 29 ANDON_STOP** | **Anti-Hallucination Discipline**: isolates 1,449 test/example/doc files and refuses to fabricate production `VERIFIED` claims |

---

## Core Design Guarantees

- **Zero Code Retention (Local-First)**: Python 3.11+ standard library only (`dependencies = []`). Raw source files never leave your machine. Even in optional hybrid mode (`GEMINI_API_KEY` set without `--offline`), only stripped AST/config metadata from `scan_facts.json` is transmitted — never raw files or code snippets.
- **Jidoka Andon-Stop Discipline**: Borrowed from Toyota Production System quality engineering. Aegis-Prep **never hallucinates `VERIFIED`**. Any control lacking deterministic production code/IaC proof, contradicted by a risk finding (hardcoded secret, `shell=True`, insecure `jwt.decode` with `verify_signature=False`/`alg=none`, root container, floating base image, or mixed commercial/enterprise LLM routing without ZDR), partially unverified in a compound question, or requiring external/legal attestation halts cleanly as `ANDON_STOP` (`[HUMAN ACTION REQUIRED]`).
- **Non-Production Path Isolation**: Files under `tests/`, `__tests__/`, `integration_tests/`, `examples/`, `docs/`, `evals/`, `fixtures/`, or `*.test.*` / `test_*.py` remain hashed in `manifest_sha256` and scanned for leaked high-confidence provider credentials, but **never** earn positive production `VERIFIED` verdicts.
- **NDA-Safe Disclosure Toggle, `--strip-snippets` & Print/PDF Export**: The interactive HTML report opens in **`AST Fact & Hash Only (NDA-Safe)`** view by default, with one-click global/per-citation snippet inspection, `/` search, RFC-4180 CSV export, and `@media print` PDF export. For strict external NDA forwarding where **zero source code bytes** may exist in the HTML DOM, pass **`--strip-snippets`** to physically omit all code snippet blocks from the generated HTML.
- **Mandatory Secret Scrubbing**: Extracted snippets and summaries pass through `aegis_prep/redactor.py` (`****REDACTED****`), covering OpenAI, Anthropic, Google, AWS (`AKIA`/`ASIA` + SigV4 `X-Amz-Security-Token`/`X-Amz-Signature`), GitHub, Slack, Stripe, HuggingFace, Tavily, Groq, xAI, PEM private keys, JWTs, Bearer tokens, connection strings, and `.env` credential assignments.

---

## Quick Start

### 1. Clone and create an isolated environment with `uv`

```bash
git clone https://github.com/aegis-prep/aegis-prep.git
cd aegis-prep
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -e ".[dev]"
```

### 2. Run an offline scan against the included reference AI SaaS fixture

```bash
uv run python -m aegis_prep scan \
  --repo ./fixtures/sample_ai_saas \
  --questions ./fixtures/buyer_questionnaire.csv \
  --out ./dist \
  --offline
```

Output artifacts in `./dist`:

- `dist/scan_facts.json` — Deterministic repository manifest SHA-256, Git metadata, discovered third-party subprocessors, redacted facts, and per-question verdicts.
- `dist/evidence_room_report.html` — Zero-CDN, single-file CISO Evidence Room report.

### 3. Scan any local repository with the built-in 30-question CAIQ + AI Security baseline

```bash
# Interactive internal review report (snippets redacted & hidden by default)
uv run python -m aegis_prep scan --repo /path/to/your-repo --out ./dist --offline

# Strict external buyer report (physically strips all code snippets from the HTML DOM)
uv run python -m aegis_prep scan --repo /path/to/your-repo --out ./dist --offline --strip-snippets
```

---

## What Static Analysis Proves vs. What Always Halts (`ANDON_STOP`)

| Deterministic Static Verification (`CODE VERIFIED` when backed by code/IaC) | Always Halts as `ANDON_STOP` (`[HUMAN ACTION REQUIRED]`) |
| --- | --- |
| **LLM / AI SDK Governance**: OpenAI (`store=False`, `X-OpenAI-ZDR`), Anthropic ZDR headers, Vertex AI (`vertexai=True`), AWS Bedrock, Azure OpenAI, LangChain/LiteLLM | **External Certifications**: SOC 2 Type II, ISO/IEC 27001, HIPAA, PCI-DSS, FedRAMP |
| **Agent & MCP Boundaries (Python & TS/JS)**: `registerTool` / `@server.tool`, `inputSchema`, `readOnlyHint` / `destructiveHint` (camelCase & snake_case), AST/static scan for `eval`/`exec`/`subprocess`/`child_process` | **Third-Party Security Testing**: Penetration tests, adversarial AI red-teaming reports |
| **IaC & Encryption**: Terraform KMS keys & rotation (`enable_key_rotation`), S3/RDS encryption at rest, S3 Public Access Blocks, TLS 1.2/1.3 & `aws:SecureTransport`, CloudWatch retention, DB backups/S3 versioning, Security Group ingress checks | **Legal & Vendor Contracts**: Executed DPAs, Zero Data Retention contractual addenda, BAAs, cyber insurance |
| **Containers & App Controls**: Multi-stage-aware Dockerfile pinned version tags/digests (flags `:latest` & floating tags like `node:slim`), non-root `USER`, `HEALTHCHECK`, JWT/OAuth2 auth, RBAC guards, HTTPS/HSTS middleware, audit loggers | **Operational Governance**: Incident Response SLAs, BCDR failover drills, quarterly access reviews, HR offboarding, Right-to-Erasure runbooks, HITL approval workflows |
| **Subprocessors & Secret Hygiene**: Dependency manifest discovery (`requirements.txt`, `pyproject.toml`, `package.json`) + `****REDACTED****` credential scanning | **Conflicting Risk Findings**: Any hardcoded secret, `store=True`, root container, floating base image, or unsafe `subprocess` blocks verification |

---

## Optional Hybrid Mode (`GEMINI_API_KEY`)

When `--offline` is omitted and `GEMINI_API_KEY` is set in your environment, Aegis-Prep transmits **only** the stripped AST/config metadata from `scan_facts.json` (zero raw source code, zero code snippets; API key passed via the `x-goog-api-key` HTTP header, never in URL query parameters) to Gemini for prose drafting. A mandatory post-validation **Jidoka Guardrail** overrides any LLM `VERIFIED` claim lacking valid non-risk `fact_id` citations or attempting to bypass human-only compliance attestations.

---

## Development & Verification

```bash
uv run pytest -v
```

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
