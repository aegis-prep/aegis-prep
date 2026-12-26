"""Jidoka Rubric Matcher: verifies security questionnaires strictly against extracted facts.

Core Jidoka Principle (Andon Stop):
- Every `VERIFIED` answer MUST be backed by concrete extracted facts (file path, line range, SHA-256).
- Any question lacking verifiable static evidence, contradicted by a risk finding, or requiring
  organizational/legal/operational attestation MUST stop as `ANDON_STOP` (`[HUMAN ACTION REQUIRED]`).
"""

from __future__ import annotations

import csv
import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aegis_prep.default_questions import DEFAULT_QUESTIONS
from aegis_prep.models import EvaluatedQuestion, EvidenceCitation, Fact, QuestionItem, ScanResult


@dataclass(frozen=True, slots=True)
class _RubricRule:
    rule_id: str
    topic: str
    pattern: re.Pattern[str]
    required_any_tags: tuple[str, ...]
    blocking_tags: tuple[str, ...] = ()
    verified_intro: str = ""
    andon_missing_reason: str = ""
    andon_blocked_reason: str = ""
    checklist: tuple[str, ...] = ()


# Questions that inherently require human/organizational attestation outside source code.
_HUMAN_ONLY_ATTESTATION_PATTERNS: tuple[tuple[str, re.Pattern[str], str, tuple[str, ...]], ...] = (
    (
        "SOC2_ISO_CERT",
        re.compile(r"\b(soc\s*2|iso/?iec\s*27001|iso\s*27001|hipaa\s+attestation|pci[\s-]*dss|fedramp)\b", re.I),
        "Compliance certifications (SOC 2 Type II, ISO 27001, etc.) are external auditor attestations and cannot be proven solely from source code.",
        (
            "Attach the latest independent auditor report or bridge letter (SOC 2 Type II / ISO 27001 certificate).",
            "Confirm validity period and scope coverage for the target AI SaaS product.",
        ),
    ),
    (
        "PENTEST_REPORT",
        re.compile(r"\b(penetration\s+tests?|pen[\s-]*tests?|red[\s-]*team(?:ing)?|adversarial\s+red)\b", re.I),
        "Third-party penetration tests and adversarial red-team exercises require signed external assessment reports not stored in source code.",
        (
            "Attach the executive summary of the most recent independent penetration test / AI red-team report.",
            "Confirm remediation status of any Critical/High findings.",
        ),
    ),
    (
        "DPA_LEGAL_CONTRACT",
        re.compile(r"\b(data\s+processing\s+agreements?|dpas?|baas?|signed\s+.*addend(?:um|a)|cyber\s+insurance|background\s+checks?)\b", re.I),
        "Executed legal agreements (DPAs, ZDR addenda, BAAs), insurance certificates, and HR vetting cannot be verified from source code.",
        (
            "Verify executed DPAs and Zero Data Retention addenda with each listed subprocessor.",
            "Upload legal/procurement attestation or link to the trust center packet.",
        ),
    ),
    (
        "INCIDENT_RESPONSE_BCDR",
        re.compile(r"\b(incident\s+response\s+plans?|breach\s+notification\s+slas?|bcdr|failover\s+drills?|disaster\s+recovery\s+drills?|tabletop\s+exercises?)\b", re.I),
        "Operational SLAs, Incident Response Plans, and DR drill records are governance artifacts outside application source code.",
        (
            "Provide the current Incident Response Policy and documented customer notification SLA (e.g., 24h/72h).",
            "Attach evidence/date of the most recent BCDR failover test.",
        ),
    ),
    (
        "OFFBOARDING_ACCESS_REVIEW",
        re.compile(r"\b(quarterly\s+.*access|access\s+.*reviewed\s+quarterly|employee\s+offboarding|revoked\s+within\s+\d+\s+hours)\b", re.I),
        "Periodic user access reviews and HR offboarding SLAs are operational IAM controls that cannot be proven by repository static analysis.",
        (
            "Attach latest quarterly production access review sign-off log.",
            "Document IdP/HRIS offboarding deprovisioning SLA evidence.",
        ),
    ),
    (
        "RIGHT_TO_ERASURE_SLA",
        re.compile(r"\b(right[\s-]*to[\s-]*erasure|permanently\s+deleted\s+within\s+\d+\s+days|contract\s+termination.*delet)\b", re.I),
        "End-to-end customer data deletion SLAs across backups, logs, and subprocessors require operational runbook verification.",
        (
            "Verify automated tenant purge workflow and backup expiration windows.",
            "Confirm written data deletion SLA and certificate of destruction process.",
        ),
    ),
)

_RUBRIC_RULES: tuple[_RubricRule, ...] = (
    _RubricRule(
        rule_id="LLM_ZDR_OPT_OUT",
        topic="LLM Training Opt-Out & Zero Data Retention",
        pattern=re.compile(
            r"\b(train(?:ing)?|opt[\s-]*out|zero\s+data\s+retention|zdr|store\s*=\s*false|disable\s+upstream\s+llm|data\s+storage/retention)\b",
            re.I,
        ),
        required_any_tags=("llm_training_opt_out", "zero_data_retention"),
        blocking_tags=("llm_data_retention_enabled", "llm_direct_commercial_without_zdr"),
        verified_intro="Upstream LLM data storage and provider model training are explicitly disabled in code.",
        andon_missing_reason="No explicit LLM training opt-out (`store=False`, ZDR header, Vertex AI, or AWS Bedrock) was found in the scanned codebase.",
        andon_blocked_reason="Conflicting LLM retention configuration (`store=True`) or direct commercial LLM SDK calls without ZDR headers were detected, blocking full verification.",
        checklist=(
            "Set `store=False` / ZDR headers on all commercial LLM clients or route all traffic through enterprise Vertex AI / AWS Bedrock endpoints.",
            "Confirm enterprise Zero Data Retention (ZDR) contractual addendum is active on provider accounts.",
        ),
    ),
    _RubricRule(
        rule_id="LLM_ENTERPRISE_ENDPOINT",
        topic="Enterprise Cloud AI Endpoints (Bedrock / Vertex AI / Azure OpenAI)",
        pattern=re.compile(r"\b(enterprise[\s-]*managed\s+cloud\s+ai|bedrock|vertex\s*ai|azure\s+openai)\b", re.I),
        required_any_tags=("enterprise_ai_endpoint",),
        blocking_tags=("llm_direct_commercial_without_zdr",),
        verified_intro="LLM inference is routed through enterprise-managed cloud AI endpoints verified in application code.",
        andon_missing_reason="No enterprise cloud AI endpoint configuration (AWS Bedrock, Google Vertex AI, or Azure OpenAI) was detected in the repository.",
        andon_blocked_reason="Mixed LLM routing detected: direct commercial LLM SDK clients without ZDR headers coexist alongside optional enterprise endpoints.",
        checklist=(
            "Verify whether production traffic is strictly pinned to enterprise Bedrock/Vertex AI/Azure endpoints or also uses direct commercial APIs.",
            "If direct commercial APIs are used in production, configure ZDR headers / `store=False` and attach enterprise ZDR documentation.",
        ),
    ),
    _RubricRule(
        rule_id="SUBPROCESSOR_INVENTORY",
        topic="Third-Party Subprocessor Inventory",
        pattern=re.compile(r"\b(subprocessors?|third[\s-]*party\s+ai.*inventory|vendor\s+inventory|external\s+.*sdks?)\b", re.I),
        required_any_tags=("subprocessors_inventory",),
        verified_intro="Third-party AI, cloud, database, and observability subprocessors were deterministically inventoried from repository dependency manifests.",
        andon_missing_reason="No supported dependency manifests (`requirements.txt`, `pyproject.toml`, `package.json`) with identifiable subprocessors were found.",
        checklist=(
            "Review and publish the complete external subprocessor list including non-code SaaS vendors.",
        ),
    ),
    _RubricRule(
        rule_id="SECRET_HYGIENE",
        topic="Secret Management & Zero Hardcoded Credentials",
        pattern=re.compile(r"\b(hardcoded\s+secrets?|hardcoded\s+credentials?|api\s+keys?\s+loaded|secrets?\s+manager|environment\s+variables?)\b", re.I),
        required_any_tags=("secret_management_env_only", "secret_manager_used"),
        blocking_tags=("hardcoded_secret_detected",),
        verified_intro="Static credential analysis confirmed runtime secret retrieval via environment/secrets manager with zero hardcoded credentials in source code.",
        andon_missing_reason="Could not verify environment-based or secrets-manager credential loading across the repository.",
        andon_blocked_reason="Hardcoded credential/API key pattern(s) were detected in the repository and automatically redacted. Verification halted by Jidoka Andon Stop.",
        checklist=(
            "Immediately rotate any exposed credentials detected in source code and purge them from Git history.",
            "Replace literal secrets with runtime environment variables or cloud Secrets Manager lookups.",
        ),
    ),
    _RubricRule(
        rule_id="MCP_INPUT_SCHEMA",
        topic="MCP / Agent Tool Input Schema Boundaries",
        pattern=re.compile(r"\b(mcp.*schemas?|tool.*input\s+schemas?|structured\s+input\s+schemas?|constrain\s+tool\s+parameters)\b", re.I),
        required_any_tags=("mcp_input_schema",),
        verified_intro="AI agent / MCP tools are declared with explicit structured `inputSchema` definitions constraining tool arguments.",
        andon_missing_reason="No MCP or agent tool definitions with explicit `inputSchema` validation were found in the codebase.",
        checklist=(
            "Define JSON Schema (`inputSchema`) validation for every agent/MCP tool exposed to LLMs.",
        ),
    ),
    _RubricRule(
        rule_id="MCP_TOOL_ANNOTATIONS",
        topic="MCP Tool Boundary Annotations (readOnlyHint / destructiveHint)",
        pattern=re.compile(r"\b(readonlyhint|destructivehint|boundary\s+annotations?|read[\s-]*only\s+operations\s+from\s+state[\s-]*mutating)\b", re.I),
        required_any_tags=("mcp_tool_annotations", "mcp_readonly_boundary"),
        verified_intro="MCP / agent tool definitions explicitly declare `readOnlyHint` and `destructiveHint` boundary metadata.",
        andon_missing_reason="No MCP tool boundary annotations (`readOnlyHint` / `destructiveHint`) were detected in the repository.",
        checklist=(
            "Add `readOnlyHint` and `destructiveHint` annotations to all MCP tools.",
            "Ensure destructive tools require explicit confirmation gates.",
        ),
    ),
    _RubricRule(
        rule_id="NO_DANGEROUS_EXEC",
        topic="Avoidance of Arbitrary Shell / Dynamic Code Execution",
        pattern=re.compile(r"\b(eval|exec|shell\s*=\s*true|arbitrary\s+shell|dynamic\s+code\s+.*execution|os\.system|subprocess)\b", re.I),
        required_any_tags=("no_dangerous_exec_detected",),
        blocking_tags=("dangerous_execution", "rce_surface"),
        verified_intro="Deterministic Python AST analysis across the codebase confirmed zero unsafe dynamic code or shell execution primitives (`eval`, `exec`, `subprocess`, `os.system`).",
        andon_missing_reason="No Python AST negative verification record was produced for arbitrary execution primitives.",
        andon_blocked_reason="Potentially unsafe execution primitive (`eval`, `exec`, `subprocess`, or `os.system`) was detected in source code.",
        checklist=(
            "Audit every flagged `subprocess`/`eval`/`exec` call site for sandboxing and strict argument allowlisting.",
            "Remove `shell=True` and replace dynamic execution with parameterized safe APIs.",
        ),
    ),
    _RubricRule(
        rule_id="ENCRYPTION_AT_REST_KMS",
        topic="Encryption at Rest (KMS / AES-256)",
        pattern=re.compile(r"\b(encrypt(?:ed|ion)?\s+at\s+rest|kms[\s-]*managed|aes[\s-]*256|storage_encrypted)\b", re.I),
        required_any_tags=("encryption_at_rest", "kms_managed_key", "s3_encryption", "db_encryption"),
        verified_intro="Encryption at rest using cloud KMS / AES-256 is explicitly provisioned in infrastructure-as-code.",
        andon_missing_reason="No IaC evidence of KMS or server-side encryption at rest was found in the scanned repository.",
        checklist=(
            "Provision KMS encryption at rest for all databases and object storage buckets in Terraform/IaC.",
        ),
    ),
    _RubricRule(
        rule_id="KMS_KEY_ROTATION",
        topic="Automatic KMS Cryptographic Key Rotation",
        pattern=re.compile(r"\b(key\s+rotation|kms\s+key.*rotat|cryptographic\s+key\s+rotation)\b", re.I),
        required_any_tags=("kms_key_rotation",),
        verified_intro="Automatic KMS cryptographic key rotation (`enable_key_rotation = true`) is configured in IaC.",
        andon_missing_reason="No automatic KMS key rotation configuration (`enable_key_rotation = true`) was found in IaC files.",
        checklist=(
            "Enable `enable_key_rotation = true` on all customer-managed KMS keys in Terraform.",
        ),
    ),
    _RubricRule(
        rule_id="ENCRYPTION_IN_TRANSIT_TLS",
        topic="Encryption in Transit (TLS 1.2+ / HTTPS)",
        pattern=re.compile(r"\b(in\s+transit|tls\s*1\.[23]|https\s+enforcement|hsts|securetransport)\b", re.I),
        required_any_tags=("encryption_in_transit", "tls_enforced"),
        verified_intro="Encryption in transit (TLS 1.2/1.3 and HTTPS enforcement) is configured across infrastructure and/or application layers.",
        andon_missing_reason="No explicit TLS 1.2+/1.3 policy or HTTPS enforcement configuration was detected in the repository.",
        checklist=(
            "Enforce TLS 1.2+ / TLS 1.3 security policies on load balancers and HSTS/HTTPS middleware in application code.",
        ),
    ),
    _RubricRule(
        rule_id="PUBLIC_STORAGE_BLOCK",
        topic="Cloud Storage Public Access Block",
        pattern=re.compile(r"\b(public\s+access\s+block|public\s+exposure|bucket.*public)\b", re.I),
        required_any_tags=("public_access_blocked",),
        blocking_tags=("public_access_partial",),
        verified_intro="Cloud object storage buckets are protected by full S3 Public Access Block policies in IaC.",
        andon_missing_reason="No complete S3 Public Access Block configuration was detected in IaC files.",
        andon_blocked_reason="Only partial S3 Public Access Block settings were found; all 4 flags must be enabled.",
        checklist=(
            "Enable all four `aws_s3_bucket_public_access_block` flags (`block_public_acls`, `block_public_policy`, `ignore_public_acls`, `restrict_public_buckets`).",
        ),
    ),
    _RubricRule(
        rule_id="CONTAINER_NON_ROOT",
        topic="Non-Root Container Execution",
        pattern=re.compile(r"\b(non[\s-]*root|container.*root|dockerfile.*user)\b", re.I),
        required_any_tags=("container_non_root",),
        blocking_tags=("container_runs_as_root",),
        verified_intro="Container images are configured in the Dockerfile to execute under a dedicated non-root OS user.",
        andon_missing_reason="No Dockerfile with a non-root `USER` directive was found in the repository.",
        andon_blocked_reason="Dockerfile executes as `root` (explicitly or implicitly by omitting `USER`).",
        checklist=(
            "Add a non-privileged OS user and set a final `USER` directive in every production Dockerfile.",
        ),
    ),
    _RubricRule(
        rule_id="CONTAINER_PINNED_IMAGE",
        topic="Immutable / Pinned Container Base Images",
        pattern=re.compile(r"\b(base\s+images?.*pinned|immutable\s+version\s+tags?|floating\s*:latest|sha[\s-]*256\s+digests?)\b", re.I),
        required_any_tags=("container_image_pinned",),
        blocking_tags=("container_image_unpinned",),
        verified_intro="Container base images in the Dockerfile are pinned to explicit immutable tags or SHA-256 digests.",
        andon_missing_reason="No Dockerfile base image pinning evidence was found.",
        andon_blocked_reason="One or more Dockerfile `FROM` directives reference floating `:latest` or unpinned image tags.",
        checklist=(
            "Pin all Dockerfile `FROM` base images to exact version tags and/or `@sha256:` digests.",
        ),
    ),
    _RubricRule(
        rule_id="NETWORK_SG_RESTRICTED",
        topic="Network Firewall / Security Group Restrictions",
        pattern=re.compile(r"\b(security\s+groups?|firewalls?|0\.0\.0\.0/0|ssh\s+or\s+database\s+ports)\b", re.I),
        required_any_tags=("network_sg_restricted",),
        blocking_tags=("unrestricted_admin_ingress",),
        verified_intro="Infrastructure security groups restrict ingress without exposing SSH or database ports to `0.0.0.0/0`.",
        andon_missing_reason="No Terraform security group definitions were found to verify network ingress restrictions.",
        andon_blocked_reason="Security group exposes administrative or database ports directly to `0.0.0.0/0`.",
        checklist=(
            "Restrict SSH/database ingress CIDR ranges to private VPC subnets or bastion/SSM access.",
        ),
    ),
    _RubricRule(
        rule_id="AUTH_JWT_OAUTH",
        topic="API Authentication (JWT / OAuth2)",
        pattern=re.compile(r"\b(token[\s-]*based\s+authentication|jwt|oauth\s*2|protected\s+api\s+endpoints)\b", re.I),
        required_any_tags=("auth_jwt_oauth",),
        blocking_tags=("insecure_jwt_verification",),
        verified_intro="Token-based authentication (JWT / OAuth2 bearer enforcement) is implemented on API endpoints.",
        andon_missing_reason="No JWT or OAuth2 authentication enforcement was detected in application source files.",
        andon_blocked_reason="Insecure JWT decoding (`verify_signature=False`, `verify=False`, or `alg=none`) was detected in code, blocking authentication verification.",
        checklist=(
            "Enforce cryptographic signature verification and explicit non-`none` algorithms on all JWT decode paths.",
            "Implement JWT/OAuth2 verification middleware on all protected API routes.",
        ),
    ),
    _RubricRule(
        rule_id="RBAC_ENFORCED",
        topic="Role-Based Access Control (RBAC)",
        pattern=re.compile(r"\b(role[\s-]*based\s+access\s+control|rbac)\b", re.I),
        required_any_tags=("rbac_enforced",),
        verified_intro="Application-layer Role-Based Access Control (RBAC) guards are implemented to restrict privileged operations.",
        andon_missing_reason="No explicit RBAC guard or role enforcement pattern was detected in application source code.",
        checklist=(
            "Document and enforce RBAC role checks across privileged API endpoints.",
        ),
    ),
    _RubricRule(
        rule_id="AUDIT_LOGGING_RETENTION",
        topic="Audit Logging & Retention Policy",
        pattern=re.compile(r"\b(audit\s+logs?|log\s+retention|logging.*retention)\b", re.I),
        required_any_tags=("log_retention_configured",),
        verified_intro="Security/application audit logging with an explicit infrastructure log retention policy is configured.",
        andon_missing_reason="No explicit IaC log retention policy (`retention_in_days`) was detected in the repository.",
        checklist=(
            "Configure explicit CloudWatch / SIEM log retention periods (e.g., 90–365 days) in IaC.",
        ),
    ),
    _RubricRule(
        rule_id="AUTOMATED_BACKUPS",
        topic="Automated Backups & Object Versioning",
        pattern=re.compile(r"\b(automated.*backups?|backup.*retention|object\s+versioning|point[\s-]*in[\s-]*time\s+recovery)\b", re.I),
        required_any_tags=("backup_configured", "versioning_enabled"),
        verified_intro="Automated database backup retention and/or object storage versioning is provisioned in IaC.",
        andon_missing_reason="No automated backup retention or storage versioning configuration was found in IaC files.",
        checklist=(
            "Enable `backup_retention_period` on managed databases and object versioning on critical buckets.",
        ),
    ),
)


def load_questions(csv_path: str | Path | None) -> list[QuestionItem]:
    """Load buyer questionnaire from CSV, or fall back to built-in 30 CAIQ+AI questions."""
    if csv_path is None:
        return list(DEFAULT_QUESTIONS)

    path = Path(csv_path)
    if not path.exists():
        raise FileNotFoundError(f"Questionnaire CSV not found: {path}")

    items: list[QuestionItem] = []
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames:
            raise ValueError(f"Questionnaire CSV has no header row: {path}")

        field_map = {name.strip().lower(): name for name in reader.fieldnames if name}
        q_col = field_map.get("question") or field_map.get("prompt") or field_map.get("control_question")
        if not q_col:
            raise ValueError(
                f"Questionnaire CSV must contain a 'question' or 'Question' column. Found: {reader.fieldnames}"
            )
        id_col = field_map.get("id") or field_map.get("question_id") or field_map.get("control_id")
        cat_col = field_map.get("category") or field_map.get("domain") or field_map.get("section")

        for idx, row in enumerate(reader, start=1):
            q_text = (row.get(q_col) or "").strip()
            if not q_text:
                continue
            q_id = (row.get(id_col) or "").strip() if id_col else f"Q-{idx:03d}"
            if not q_id:
                q_id = f"Q-{idx:03d}"
            cat = (row.get(cat_col) or "").strip() if cat_col else "General Security"
            if not cat:
                cat = "General Security"
            items.append(QuestionItem(id=q_id, category=cat, question=q_text))

    return items


def _fact_to_citation(fact: Fact) -> EvidenceCitation:
    return EvidenceCitation(
        fact_id=fact.fact_id,
        domain=fact.domain,
        signal=fact.signal,
        summary=fact.summary,
        file_path=fact.file_path,
        line_start=fact.line_start,
        line_end=fact.line_end,
        file_sha256=fact.file_sha256,
        snippet_sha256=fact.snippet_sha256,
        redacted_snippet=fact.redacted_snippet,
        redactions_applied=fact.redactions_applied,
    )


def _format_citation_refs(facts: list[Fact], limit: int = 4) -> str:
    refs = []
    for f in facts[:limit]:
        loc = f"{f.file_path}:{f.line_start}" if f.line_start == f.line_end else f"{f.file_path}:{f.line_start}-{f.line_end}"
        refs.append(f"`{loc}` ({f.fact_id})")
    extra = len(facts) - limit
    if extra > 0:
        refs.append(f"+{extra} additional citation{'s' if extra > 1 else ''}")
    return ", ".join(refs)


def _summarize_verified_controls(
    matched_rules: list[_RubricRule],
    dedup_facts: list[Fact],
    scan: ScanResult,
) -> str:
    """Build a concise, deduplicated executive summary of verified controls without repeating raw ast-summary text."""
    rule_ids = {r.rule_id for r in matched_rules}
    clauses: list[str] = []

    if "SUBPROCESSOR_INVENTORY" in rule_ids and scan.subprocessors:
        vendors = sorted({s.vendor for s in scan.subprocessors})
        manifests = sorted({s.file_path for s in scan.subprocessors})
        vendor_preview = ", ".join(vendors[:8]) + (f" (+{len(vendors) - 8} more)" if len(vendors) > 8 else "")
        clauses.append(
            f"Identified {len(vendors)} external vendor(s) ({vendor_preview}) across {len(manifests)} dependency manifest(s)."
        )

    if "LLM_ZDR_OPT_OUT" in rule_ids:
        mechanisms: list[str] = []
        if any(f.metadata.get("store") is False for f in dedup_facts):
            mechanisms.append("`store=False` inference opt-out")
        if any(f.metadata.get("zdr_header") for f in dedup_facts):
            mechanisms.append("Zero Data Retention client headers")
        if any("aws_bedrock" in f.control_tags for f in dedup_facts):
            mechanisms.append("AWS Bedrock enterprise runtime")
        if any(f.metadata.get("vertexai") or "google_vertex_ai" in f.control_tags for f in dedup_facts):
            mechanisms.append("Google Cloud Vertex AI")
        if any("azure_openai" in f.control_tags for f in dedup_facts):
            mechanisms.append("Azure OpenAI")
        if mechanisms:
            clauses.append(f"Controls verified: {', '.join(mechanisms)}.")

    if "LLM_ENTERPRISE_ENDPOINT" in rule_ids:
        providers: list[str] = []
        if any("aws_bedrock" in f.control_tags for f in dedup_facts):
            providers.append("AWS Bedrock")
        if any(f.metadata.get("vertexai") or "google_vertex_ai" in f.control_tags for f in dedup_facts):
            providers.append("Google Cloud Vertex AI")
        if any("azure_openai" in f.control_tags for f in dedup_facts):
            providers.append("Azure OpenAI")
        if providers:
            clauses.append(f"Enterprise provider routing detected for {', '.join(providers)}.")

    if "SECRET_HYGIENE" in rule_ids:
        env_reads = max((int(f.metadata.get("env_secret_reads", 0)) for f in dedup_facts), default=0)
        has_sm = any("secret_manager_used" in f.control_tags for f in dedup_facts)
        parts = ["zero hardcoded credentials detected"]
        if env_reads > 0:
            parts.append(f"{env_reads} environment/secrets lookup(s)")
        if has_sm:
            parts.append("cloud Secrets Manager client")
        clauses.append(f"Key controls: {', '.join(parts)}.")

    if "MCP_INPUT_SCHEMA" in rule_ids or "MCP_TOOL_ANNOTATIONS" in rule_ids:
        schema_count = sum(1 for f in dedup_facts if "mcp_input_schema" in f.control_tags)
        ann_count = sum(1 for f in dedup_facts if "mcp_tool_annotations" in f.control_tags)
        file_count = len({f.file_path for f in dedup_facts})
        parts = []
        if "MCP_INPUT_SCHEMA" in rule_ids and schema_count:
            parts.append(f"{schema_count} schema-constrained tool definition(s)")
        if "MCP_TOOL_ANNOTATIONS" in rule_ids and ann_count:
            parts.append(f"{ann_count} tool boundary annotation(s) (`readOnlyHint` / `destructiveHint`)")
        if parts:
            clauses.append(f"Confirmed {' and '.join(parts)} across {file_count} production source file(s).")

    if "NO_DANGEROUS_EXEC" in rule_ids:
        audited = max(
            (int(f.metadata.get("code_files_audited", f.metadata.get("python_files_audited", 0))) for f in dedup_facts),
            default=0,
        )
        if audited:
            clauses.append(f"Audited {audited} production source file(s) with zero unsafe dynamic/shell execution primitives.")

    if "ENCRYPTION_AT_REST_KMS" in rule_ids:
        layers: list[str] = []
        if any("kms_managed_key" in f.control_tags for f in dedup_facts):
            layers.append("cloud KMS key management")
        if any("s3_encryption" in f.control_tags for f in dedup_facts):
            algos = sorted({str(f.metadata["algorithm"]) for f in dedup_facts if f.metadata.get("algorithm")})
            layers.append(f"S3 server-side encryption ({', '.join(algos)})" if algos else "S3 server-side encryption")
        if any("db_encryption" in f.control_tags for f in dedup_facts):
            layers.append("managed database storage encryption")
        if layers:
            clauses.append(f"Provisioned controls: {', '.join(layers)}.")

    if "KMS_KEY_ROTATION" in rule_ids:
        kms_res = sorted({str(f.metadata["resource"]) for f in dedup_facts if f.metadata.get("resource")})
        if kms_res:
            clauses.append(f"Automatic key rotation confirmed on {', '.join(f'`{r}`' for r in kms_res[:3])}.")

    if "ENCRYPTION_IN_TRANSIT_TLS" in rule_ids:
        tls_controls: list[str] = []
        for f in dedup_facts:
            if f.metadata.get("tls_policy"):
                tls_controls.append(f"`{f.metadata['tls_policy']}`")
            elif f.metadata.get("middleware"):
                tls_controls.append(f"`{f.metadata['middleware']}`")
            elif f.metadata.get("header"):
                tls_controls.append(f"`{f.metadata['header']}`")
        unique_tls = list(dict.fromkeys(tls_controls))
        if unique_tls:
            clauses.append(f"Enforced via {', '.join(unique_tls[:4])}.")

    if "PUBLIC_STORAGE_BLOCK" in rule_ids:
        buckets = sorted({str(f.metadata["resource"]) for f in dedup_facts if f.metadata.get("resource")})
        if buckets:
            clauses.append(f"All 4 public-access block flags enabled on {len(buckets)} storage policy resource(s).")

    if "CONTAINER_NON_ROOT" in rule_ids:
        users = list(dict.fromkeys(str(f.metadata["user"]) for f in dedup_facts if f.metadata.get("user")))
        df_count = len({f.file_path for f in dedup_facts})
        if users:
            user_str = ", ".join(f"`USER {u}`" for u in users[:4])
            clauses.append(f"Confirmed non-root execution ({user_str}) across {df_count} Dockerfile(s).")

    if "CONTAINER_PINNED_IMAGE" in rule_ids:
        images = list(dict.fromkeys(str(f.metadata["image"]) for f in dedup_facts if f.metadata.get("image")))
        df_count = len({f.file_path for f in dedup_facts})
        if images:
            sample = ", ".join(f"`{img}`" for img in images[:3])
            suffix = f" (+{len(images) - 3} more)" if len(images) > 3 else ""
            clauses.append(
                f"Confirmed {len(dedup_facts)} explicitly pinned base image(s) ({sample}{suffix}) across {df_count} Dockerfile(s)."
            )

    if "NETWORK_SG_RESTRICTED" in rule_ids:
        sgs = sorted({str(f.metadata["resource"]) for f in dedup_facts if f.metadata.get("resource")})
        if sgs:
            clauses.append(f"Restricted ingress verified on {len(sgs)} security group(s) with no open `0.0.0.0/0` admin/DB ports.")

    if "AUTH_JWT_OAUTH" in rule_ids or "RBAC_ENFORCED" in rule_ids:
        auth_mechs = list(dict.fromkeys(str(f.metadata["mechanism"]) for f in dedup_facts if f.metadata.get("mechanism")))
        rbac_guards = list(
            dict.fromkeys(
                str(f.metadata.get("rbac_call") or f.metadata.get("function"))
                for f in dedup_facts
                if f.metadata.get("rbac_call") or f.metadata.get("function")
            )
        )
        parts = []
        if auth_mechs:
            parts.append(f"bearer/JWT verification ({', '.join(f'`{m}`' for m in auth_mechs[:3])})")
        if rbac_guards:
            parts.append(f"RBAC guard(s) ({', '.join(f'`{g}`' for g in rbac_guards[:3])})")
        if parts:
            clauses.append(f"Enforced via {' and '.join(parts)}.")

    if "AUDIT_LOGGING_RETENTION" in rule_ids:
        days_list = sorted({int(f.metadata["retention_in_days"]) for f in dedup_facts if f.metadata.get("retention_in_days")})
        has_app_log = any("audit_logging" in f.control_tags and not f.metadata.get("retention_in_days") for f in dedup_facts)
        parts = []
        if days_list:
            parts.append(f"{'/'.join(str(d) for d in days_list)}-day IaC log retention")
        if has_app_log:
            parts.append("application-layer security audit logger")
        if parts:
            clauses.append(f"Configured with {' and '.join(parts)}.")

    if "AUTOMATED_BACKUPS" in rule_ids:
        bkp_days = sorted({int(f.metadata["backup_retention_days"]) for f in dedup_facts if f.metadata.get("backup_retention_days")})
        has_ver = any("versioning_enabled" in f.control_tags for f in dedup_facts)
        parts = []
        if bkp_days:
            parts.append(f"{'/'.join(str(d) for d in bkp_days)}-day automated DB backups")
        if has_ver:
            parts.append("S3 object versioning")
        if parts:
            clauses.append(f"Resilience controls: {', '.join(parts)}.")

    return " ".join(clauses)


def _evaluate_question_offline(item: QuestionItem, scan: ScanResult) -> EvaluatedQuestion:
    """Deterministically evaluate one question against scan facts using strict Jidoka rules."""
    q_text = item.question

    # Step 1: Check if the question inherently requires non-code human/organizational attestation
    for rule_id, pat, reason, checklist in _HUMAN_ONLY_ATTESTATION_PATTERNS:
        if pat.search(q_text):
            return EvaluatedQuestion(
                id=item.id,
                category=item.category,
                question=item.question,
                status="ANDON_STOP",
                matcher_mode="deterministic_offline",
                matched_rule=rule_id,
                answer_draft=f"[HUMAN ACTION REQUIRED] {reason}",
                andon_reason=reason,
                human_action_checklist=list(checklist),
                citations=[],
            )

    # Step 2: Match against ALL applicable deterministic technical control rubrics.
    # Jidoka compound-question rule: if a question asks about multiple controls (e.g., JWT + RBAC),
    # EVERY matched control must be verified without blocking risks to earn VERIFIED.
    matched_rules = [rule for rule in _RUBRIC_RULES if rule.pattern.search(q_text)]

    if matched_rules:
        all_verified_facts: list[Fact] = []
        all_blocking_facts: list[Fact] = []
        missing_reasons: list[str] = []
        blocked_reasons: list[str] = []
        combined_checklist: list[str] = []
        verified_intros: list[str] = []

        for rule in matched_rules:
            blocking_facts = [
                f for f in scan.facts if any(tag in f.control_tags for tag in rule.blocking_tags)
            ]
            matching_facts = [
                f
                for f in scan.facts
                if f.signal != "risk" and any(tag in f.control_tags for tag in rule.required_any_tags)
            ]

            if blocking_facts:
                refs = _format_citation_refs(blocking_facts)
                blocked_reasons.append(f"{rule.andon_blocked_reason} Flagged evidence: {refs}.")
                all_blocking_facts.extend(blocking_facts)
                all_verified_facts.extend(matching_facts)
                combined_checklist.extend(rule.checklist)
            elif matching_facts:
                verified_intros.append(rule.verified_intro)
                all_verified_facts.extend(matching_facts)
                if rule.rule_id == "AUDIT_LOGGING_RETENTION":
                    extra = [
                        f for f in scan.facts if "audit_logging" in f.control_tags and f not in matching_facts
                    ]
                    all_verified_facts.extend(extra)
            else:
                missing_reasons.append(rule.andon_missing_reason)
                combined_checklist.extend(rule.checklist)

        # Deduplicate facts preserving order
        dedup_facts: list[Fact] = []
        seen_ids: set[str] = set()
        for f in all_blocking_facts + all_verified_facts:
            if f.fact_id not in seen_ids:
                seen_ids.add(f.fact_id)
                dedup_facts.append(f)

        rule_ids_str = "+".join(r.rule_id for r in matched_rules)

        if blocked_reasons or missing_reasons:
            reason = " ".join(blocked_reasons + missing_reasons)
            unique_checklist = list(dict.fromkeys(combined_checklist))
            return EvaluatedQuestion(
                id=item.id,
                category=item.category,
                question=item.question,
                status="ANDON_STOP",
                matcher_mode="deterministic_offline",
                matched_rule=rule_ids_str,
                answer_draft=f"[HUMAN ACTION REQUIRED] {reason}",
                andon_reason=reason,
                human_action_checklist=unique_checklist,
                citations=[_fact_to_citation(f) for f in dedup_facts],
            )

        refs = _format_citation_refs(dedup_facts)
        conclusion = " ".join(dict.fromkeys(verified_intros))
        control_summary = _summarize_verified_controls(matched_rules, dedup_facts, scan)
        if control_summary:
            detail = f"{conclusion} {control_summary} Verified at {refs}."
        else:
            detail = f"{conclusion} Verified at {refs}."

        return EvaluatedQuestion(
            id=item.id,
            category=item.category,
            question=item.question,
            status="VERIFIED",
            matcher_mode="deterministic_offline",
            matched_rule=rule_ids_str,
            answer_draft=detail,
            andon_reason=None,
            human_action_checklist=[],
            citations=[_fact_to_citation(f) for f in dedup_facts],
        )

    # Step 3: Unmatched question -> NEVER guess VERIFIED; trigger ANDON_STOP
    default_reason = (
        "No deterministic code, AST, or infrastructure-as-code evidence in the repository maps to this "
        "control. Per Aegis-Prep Jidoka policy, unverified claims are halted for human review."
    )
    return EvaluatedQuestion(
        id=item.id,
        category=item.category,
        question=item.question,
        status="ANDON_STOP",
        matcher_mode="deterministic_offline",
        matched_rule="UNMAPPED_CONTROL",
        answer_draft=f"[HUMAN ACTION REQUIRED] {default_reason}",
        andon_reason=default_reason,
        human_action_checklist=[
            "Review internal security policies, architecture diagrams, or runtime cloud settings.",
            "Provide an owner-verified response and attach supporting evidence before buyer submission.",
        ],
        citations=[],
    )


def _call_gemini_facts_only(
    questions: list[QuestionItem],
    scan: ScanResult,
    api_key: str,
    model: str = "gemini-2.5-flash",
) -> dict[str, dict[str, Any]] | None:
    """Optional facts-only Gemini matcher (Zero Code Retention: sends ONLY redacted facts metadata)."""
    # Strip raw snippets entirely before sending even to Gemini — only AST summaries & tags!
    facts_only_context = {
        "repository": scan.repository,
        "subprocessors": [s.to_dict() for s in scan.subprocessors],
        "facts": [
            {
                "fact_id": f.fact_id,
                "domain": f.domain,
                "control_tags": f.control_tags,
                "signal": f.signal,
                "summary": f.summary,
                "file_path": f.file_path,
                "line_start": f.line_start,
                "line_end": f.line_end,
            }
            for f in scan.facts
        ],
    }

    prompt = (
        "You are Aegis-Prep, a strict CISO security questionnaire auditor following Jidoka Andon-Stop rules.\n"
        "You are given ONLY deterministic static-analysis facts extracted locally (zero raw source code).\n"
        "For each question, return a JSON object mapping question `id` to:\n"
        '{"status": "VERIFIED" | "ANDON_STOP", "answer_draft": "...", "cited_fact_ids": ["FACT-..."], "andon_reason": null | "..."}\n'
        "STRICT RULES:\n"
        "1. NEVER mark VERIFIED unless at least one positive/info fact_id in the facts list directly proves the control.\n"
        "2. If a risk fact contradicts the control OR the control requires human/legal/operational attestation (SOC2, pentest, DPA, SLA, HITL, MFA/SSO not in facts), MUST return ANDON_STOP with answer_draft starting with '[HUMAN ACTION REQUIRED] '.\n"
        "3. Return strictly valid JSON with no markdown fences.\n\n"
        f"FACTS_JSON:\n{json.dumps(facts_only_context, ensure_ascii=False)}\n\n"
        f"QUESTIONS:\n{json.dumps([{'id': q.id, 'category': q.category, 'question': q.question} for q in questions], ensure_ascii=False)}"
    )

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"responseMimeType": "application/json", "temperature": 0.0},
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        text = body["candidates"][0]["content"]["parts"][0]["text"]
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except (urllib.error.URLError, TimeoutError, KeyError, IndexError, json.JSONDecodeError, OSError):
        return None
    return None


def match_questionnaire(
    questions: list[QuestionItem],
    scan: ScanResult,
    *,
    offline: bool = True,
    gemini_model: str = "gemini-2.5-flash",
) -> list[EvaluatedQuestion]:
    """Evaluate all questions against scan facts.

    Uses 100% deterministic offline matching when `offline=True` or `GEMINI_API_KEY` is unset.
    When `offline=False` and `GEMINI_API_KEY` is set, invokes Gemini using ONLY `scan_facts`
    metadata (zero raw code) and enforces a mandatory post-validation Jidoka guardrail.
    """
    api_key = "" if offline else os.environ.get("GEMINI_API_KEY", "").strip()

    if not api_key:
        return [_evaluate_question_offline(q, scan) for q in questions]

    llm_map = _call_gemini_facts_only(questions, scan, api_key, model=gemini_model)
    if not llm_map:
        # Graceful deterministic fallback if API is unreachable
        return [_evaluate_question_offline(q, scan) for q in questions]

    fact_index = {f.fact_id: f for f in scan.facts}
    results: list[EvaluatedQuestion] = []

    for q in questions:
        offline_baseline = _evaluate_question_offline(q, scan)
        entry = llm_map.get(q.id)
        if not isinstance(entry, dict):
            results.append(offline_baseline)
            continue

        raw_status = str(entry.get("status", "ANDON_STOP")).upper()
        cited_ids = [cid for cid in (entry.get("cited_fact_ids") or []) if cid in fact_index]
        cited_facts = [fact_index[cid] for cid in cited_ids]
        has_risk_citation = any(f.signal == "risk" for f in cited_facts)

        # Post-validation Jidoka Guardrail:
        # Never allow LLM to claim VERIFIED without valid non-risk fact citations, or override a human-only attestation rule.
        if (
            raw_status == "VERIFIED"
            and cited_facts
            and not has_risk_citation
            and offline_baseline.matched_rule not in {r[0] for r in _HUMAN_ONLY_ATTESTATION_PATTERNS}
        ):
            results.append(
                EvaluatedQuestion(
                    id=q.id,
                    category=q.category,
                    question=q.question,
                    status="VERIFIED",
                    matcher_mode="gemini_facts_only",
                    matched_rule=offline_baseline.matched_rule,
                    answer_draft=str(entry.get("answer_draft") or offline_baseline.answer_draft),
                    andon_reason=None,
                    human_action_checklist=[],
                    citations=[_fact_to_citation(f) for f in cited_facts],
                )
            )
        else:
            reason = str(entry.get("andon_reason") or offline_baseline.andon_reason or "Unverified control.")
            draft = str(entry.get("answer_draft") or f"[HUMAN ACTION REQUIRED] {reason}")
            if not draft.startswith("[HUMAN ACTION REQUIRED]"):
                draft = f"[HUMAN ACTION REQUIRED] {draft}"
            mode = "gemini_andon_override" if raw_status == "VERIFIED" else "gemini_facts_only"
            results.append(
                EvaluatedQuestion(
                    id=q.id,
                    category=q.category,
                    question=q.question,
                    status="ANDON_STOP",
                    matcher_mode=mode,
                    matched_rule=offline_baseline.matched_rule,
                    answer_draft=draft,
                    andon_reason=reason,
                    human_action_checklist=offline_baseline.human_action_checklist
                    or ["Provide human security review and attach supporting evidence."],
                    citations=[_fact_to_citation(f) for f in cited_facts] or offline_baseline.citations,
                )
            )

    return results
