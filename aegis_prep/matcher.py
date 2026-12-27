"""Jidoka Rubric Matcher: verifies security questionnaires strictly against extracted facts.

Core Jidoka Principle (Andon Stop):
- Every `PATTERN_FOUND` answer MUST be backed by concrete extracted facts (file path, line range, SHA-256).
- Any question lacking verifiable static evidence, contradicted by a risk finding, or requiring
  organizational/legal/operational attestation MUST stop as `ANDON_STOP` (`[HUMAN ACTION REQUIRED]`).
"""

from __future__ import annotations

import csv
import re
from dataclasses import dataclass
from pathlib import Path

from aegis_prep.default_questions import DEFAULT_QUESTIONS
from aegis_prep.models import EvaluatedQuestion, EvidenceCitation, Fact, QuestionItem, ScanResult


@dataclass(frozen=True, slots=True)
class _RubricRule:
    rule_id: str
    topic: str
    required_any_tags: tuple[str, ...]
    blocking_tags: tuple[str, ...] = ()
    always_andon: bool = False
    reference_tags: tuple[str, ...] = ()
    verified_intro: str = ""
    andon_missing_reason: str = ""
    andon_blocked_reason: str = ""
    checklist: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class _HumanAttestationRule:
    rule_id: str
    reason: str
    checklist: tuple[str, ...]


# Controls that inherently require human/organizational attestation outside source code.
_HUMAN_ATTESTATION_RULES: dict[str, _HumanAttestationRule] = {
    "SOC2_ISO_CERT": _HumanAttestationRule(
        rule_id="SOC2_ISO_CERT",
        reason="Compliance certifications (SOC 2 Type II, ISO 27001, etc.) are external auditor attestations and cannot be proven solely from source code.",
        checklist=(
            "Attach the latest independent auditor report or bridge letter (SOC 2 Type II / ISO 27001 certificate).",
            "Confirm validity period and scope coverage for the target product.",
        ),
    ),
    "PENTEST_REPORT": _HumanAttestationRule(
        rule_id="PENTEST_REPORT",
        reason="Third-party penetration tests and adversarial red-team exercises require signed external assessment reports not stored in source code.",
        checklist=(
            "Attach the executive summary of the most recent independent penetration test / AI red-team report.",
            "Confirm remediation status of any Critical/High findings.",
        ),
    ),
    "DPA_LEGAL_CONTRACT": _HumanAttestationRule(
        rule_id="DPA_LEGAL_CONTRACT",
        reason="Executed legal agreements (DPAs, data-retention addenda, BAAs), insurance certificates, and HR vetting cannot be verified from source code.",
        checklist=(
            "Verify executed DPAs and data-retention terms with each listed third-party vendor.",
            "Upload legal/procurement attestation or link to the trust center packet.",
        ),
    ),
    "INCIDENT_RESPONSE_BCDR": _HumanAttestationRule(
        rule_id="INCIDENT_RESPONSE_BCDR",
        reason="Operational SLAs, Incident Response Plans, and DR drill records are governance artifacts outside application source code.",
        checklist=(
            "Provide the current Incident Response Policy and documented customer notification SLA (e.g., 24h/72h).",
            "Attach evidence/date of the most recent BCDR failover test.",
        ),
    ),
    "OFFBOARDING_ACCESS_REVIEW": _HumanAttestationRule(
        rule_id="OFFBOARDING_ACCESS_REVIEW",
        reason="Periodic user access reviews and HR offboarding SLAs are operational IAM controls that cannot be proven by repository static analysis.",
        checklist=(
            "Attach latest quarterly production access review sign-off log.",
            "Document IdP/HRIS offboarding deprovisioning SLA evidence.",
        ),
    ),
    "RIGHT_TO_ERASURE_SLA": _HumanAttestationRule(
        rule_id="RIGHT_TO_ERASURE_SLA",
        reason="End-to-end customer data deletion SLAs across backups, logs, and external vendors require operational runbook verification.",
        checklist=(
            "Verify automated tenant purge workflow and backup expiration windows.",
            "Confirm written data deletion SLA and certificate of destruction process.",
        ),
    ),
    "HUMAN_OPERATIONAL_REVIEW": _HumanAttestationRule(
        rule_id="HUMAN_OPERATIONAL_REVIEW",
        reason="This control requires operational, architectural, or runtime verification outside static repository analysis.",
        checklist=(
            "Review internal security policies, architecture diagrams, CI/CD pipelines, or runtime cloud settings.",
            "Provide an owner-verified response and attach supporting evidence before submission.",
        ),
    ),
}

_RUBRIC_RULES: tuple[_RubricRule, ...] = (
    _RubricRule(
        rule_id="LLM_ZDR_OPT_OUT",
        topic="LLM Training Opt-Out & Data Retention Policy",
        required_any_tags=(),
        always_andon=True,
        reference_tags=("llm_response_storage_disabled", "llm_data_retention_enabled", "llm_sdk_detected"),
        andon_missing_reason=(
            "Data retention and model training opt-out are governed by provider contracts and organization-level "
            "account settings, and cannot be proven from source code alone."
        ),
        checklist=(
            "Verify executed contractual data-retention / training opt-out terms in each LLM provider's enterprise console.",
            "Review any referenced per-call `store=False` flags and detected LLM SDKs below to confirm runtime alignment.",
        ),
    ),
    _RubricRule(
        rule_id="LLM_ENTERPRISE_ENDPOINT",
        topic="Detected Cloud AI / LLM SDKs",
        required_any_tags=("enterprise_ai_endpoint",),
        blocking_tags=("llm_direct_commercial_client", "direct_llm_http_endpoint", "python_parse_failed", "file_analysis_failed"),
        verified_intro="Cloud AI SDK client patterns were detected in application code (confirm runtime routing and account policies separately).",
        andon_missing_reason="No cloud AI SDK configuration (AWS Bedrock, Google Vertex AI, or Azure OpenAI) was detected in production paths.",
        andon_blocked_reason="Mixed LLM routing detected: direct commercial/custom LLM SDK imports/clients, direct LLM HTTP API endpoints, or Python AST parse failures block static confirmation.",
        checklist=(
            "Review the list of detected LLM SDKs and direct HTTP endpoints below and confirm which endpoints carry production customer data.",
            "Verify contractual data-handling terms for every active LLM provider endpoint.",
        ),
    ),
    _RubricRule(
        rule_id="SUBPROCESSOR_INVENTORY",
        topic="Detected third-party SDKs (known-SDK catalog only)",
        required_any_tags=("subprocessors_inventory",),
        blocking_tags=("sdk_imported_not_in_manifest", "manifest_parse_failed", "python_parse_failed", "file_analysis_failed"),
        verified_intro="Third-party AI, cloud, database, and observability SDK package entries were detected in supported repository dependency manifests (known-SDK catalog only).",
        andon_missing_reason="No supported dependency manifests (`requirements.txt`, `pyproject.toml`, `package.json`) with identifiable third-party SDKs were found in production paths.",
        andon_blocked_reason="One or more cataloged third-party SDKs are imported in production code but missing from scanned dependency manifests (inventory incomplete).",
        checklist=(
            "Reconcile production SDK imports against repository dependency manifests.",
            "Review and publish the complete external vendor list including non-code SaaS vendors.",
        ),
    ),
    _RubricRule(
        rule_id="SECRET_HYGIENE",
        topic="Secret Management & Zero Hardcoded Credentials",
        required_any_tags=("secret_management_env_only", "secret_manager_used"),
        blocking_tags=(
            "hardcoded_secret_detected",
            "env_secret_literal_fallback",
            "scan_coverage_incomplete_for_secrets",
            "python_parse_failed",
            "file_analysis_failed",
        ),
        verified_intro="Environment/secrets-manager lookup patterns were detected with no matching hardcoded credential patterns in the scanned files.",
        andon_missing_reason="Could not detect environment-based or secrets-manager credential loading in production paths.",
        andon_blocked_reason="Secret hygiene verification halted due to a blocking finding.",
        checklist=(
            "Load all API keys and credentials from runtime environment variables or a managed secrets store (e.g., AWS Secrets Manager, Vault).",
        ),
    ),
    _RubricRule(
        rule_id="MCP_INPUT_SCHEMA",
        topic="MCP Tool Input Schema Boundaries",
        required_any_tags=("mcp_input_schema",),
        blocking_tags=("mcp_tool_count_unresolved", "python_parse_failed", "file_analysis_failed"),
        verified_intro="Input schema declarations (literal inputSchema, or a typed Python signature from which the SDK derives one) were detected on all scanned MCP tool registrations. Other agent-tool frameworks (OpenAI function-calling JSON, `@function_tool`, LangChain `@tool`) are not evaluated.",
        andon_missing_reason="No MCP tool registrations with an input schema were detected in production paths. Other agent-tool frameworks (OpenAI function-calling JSON, `@function_tool`, LangChain `@tool`) are not evaluated.",
        andon_blocked_reason="MCP tool count could not be fully resolved statically.",
        checklist=(
            "Define JSON Schema (`inputSchema`) or typed parameter validation for every MCP tool exposed to LLMs.",
        ),
    ),
    _RubricRule(
        rule_id="MCP_TOOL_ANNOTATIONS",
        topic="MCP Tool Boundary Annotations (readOnlyHint / destructiveHint)",
        required_any_tags=("mcp_tool_annotations", "mcp_readonly_boundary"),
        blocking_tags=("mcp_tool_count_unresolved", "python_parse_failed", "file_analysis_failed"),
        verified_intro="`readOnlyHint` and/or `destructiveHint` metadata properties were detected on all scanned MCP tool registrations.",
        andon_missing_reason="No MCP tool boundary annotations (`readOnlyHint` / `destructiveHint`) were detected in production paths.",
        andon_blocked_reason="MCP tool count could not be fully resolved statically.",
        checklist=(
            "Add `readOnlyHint` and `destructiveHint` annotations to all MCP tools.",
            "Ensure destructive tools require explicit confirmation gates.",
        ),
    ),
    _RubricRule(
        rule_id="NO_DANGEROUS_EXEC",
        topic="Enumerated Dangerous Execution Pattern Check",
        required_any_tags=("no_dangerous_exec_detected",),
        blocking_tags=("dangerous_execution", "exec_surface", "python_parse_failed", "file_analysis_failed", "exec_analysis_incomplete"),
        verified_intro="No matches found for enumerated dangerous execution patterns (static reference only; manual review required).",
        andon_missing_reason=(
            "Static pattern scanning cannot prove the absence of dangerous execution primitives "
            "(human code review is required; enumerated patterns were checked as reference only)."
        ),
        andon_blocked_reason=(
            "Dangerous execution primitive matched, Python AST parse failed, or execution analysis was incomplete "
            "(human code review is required)."
        ),
        checklist=(
            "Audit every flagged execution call site for sandboxing and strict argument allowlisting, or fix any syntax/parse failures.",
            "Remove `shell=True` and replace dynamic execution with parameterized safe APIs.",
            "Perform manual code review to confirm no unmodeled execution paths exist.",
        ),
        always_andon=True,
        reference_tags=(
            "no_dangerous_exec_detected",
            "dangerous_execution",
            "exec_surface",
            "python_parse_failed",
            "file_analysis_failed",
            "exec_analysis_incomplete",
        ),
    ),
    _RubricRule(
        rule_id="ENCRYPTION_AT_REST_KMS",
        topic="Encryption at Rest (KMS-Managed Keys in IaC)",
        required_any_tags=("s3_encryption_kms", "db_encryption_kms"),
        blocking_tags=(
            "db_unencrypted_at_rest",
            "storage_unencrypted_at_rest",
            "s3_encryption_aes256_no_kms",
            "s3_encryption_bucket_unmatched",
            "db_encryption_no_kms",
            "encryption_at_rest_unresolved",
            "datastore_type_unevaluated",
            "terraform_parse_incomplete",
            "terraform_json_unsupported",
        ),
        verified_intro="KMS-backed storage and/or database encryption-at-rest patterns were detected across all checked Terraform resource definitions.",
        andon_missing_reason="No KMS-backed S3 (`aws:kms` / `kms_master_key_id`) or managed database encryption (`storage_encrypted = true` with KMS key reference) was found in Terraform `resource` blocks in production paths (module arguments and module contents are not evaluated).",
        andon_blocked_reason="One or more storage/database resources in Terraform lack KMS encryption, disable encryption, use non-literal settings, or could not be fully parsed.",
        checklist=(
            "Configure `sse_algorithm = \"aws:kms\"` (or `aws:kms:dsse`) with KMS keys on S3 buckets and set `storage_encrypted = true` with a non-empty KMS key reference on every managed database resource.",
        ),
    ),
    _RubricRule(
        rule_id="KMS_KEY_ROTATION",
        topic="Automatic KMS Cryptographic Key Rotation",
        required_any_tags=("kms_key_rotation",),
        blocking_tags=("kms_key_rotation_disabled", "terraform_parse_incomplete", "terraform_json_unsupported"),
        verified_intro="`enable_key_rotation = true` (or annual `rotation_period`) was detected on all scanned KMS key resources in IaC.",
        andon_missing_reason="No automatic KMS key rotation configuration (`enable_key_rotation = true`) was found in Terraform `resource` blocks in production paths (module arguments and module contents are not evaluated).",
        andon_blocked_reason="One or more KMS key resources in IaC do not set annual automatic rotation, or Terraform parsing was incomplete.",
        checklist=(
            "Enable `enable_key_rotation = true` on all customer-managed KMS keys in Terraform.",
        ),
    ),
    _RubricRule(
        rule_id="ENCRYPTION_IN_TRANSIT_TLS",
        topic="Encryption in Transit (TLS 1.2+ / HTTPS)",
        required_any_tags=("encryption_in_transit", "tls_enforced"),
        blocking_tags=(
            "tls_verification_disabled",
            "tls_legacy_protocol",
            "transit_encryption_disabled",
            "transit_encryption_unresolved",
            "plaintext_listener",
            "lb_listener_protocol_unresolved",
            "lb_listener_type_unresolved",
            "lb_listener_redirect_unresolved",
            "tls_policy_legacy",
            "tls_policy_omitted",
            "cloudfront_default_certificate_used",
            "cloudfront_default_cert_unresolved",
            "cloudfront_plaintext_allowed",
            "cloudfront_vpp_unresolved",
            "tls_middleware_disabled",
            "python_parse_failed",
            "file_analysis_failed",
            "terraform_parse_incomplete",
            "terraform_json_unsupported",
        ),
        verified_intro="TLS 1.2/1.3 policy or HTTPS/HSTS configuration patterns were detected in IaC and/or application code.",
        andon_missing_reason="No explicit TLS 1.2+/1.3 policy or HTTPS enforcement configuration was detected in Terraform `resource` blocks (module arguments and module contents are not evaluated) or supported application code (Python HTTPS/HSTS middleware and JS/TS `helmet()`; framework `headers()` and reverse-proxy configs are not evaluated) in production paths.",
        andon_blocked_reason="Insecure TLS setting (`verify=False` / `CERT_NONE` / legacy TLS), plaintext HTTP listener without redirect, or incomplete Terraform parsing blocked verification.",
        checklist=(
            "Enforce TLS 1.2+ / TLS 1.3 security policies on load balancers and HSTS/HTTPS middleware in application code.",
        ),
    ),
    _RubricRule(
        rule_id="PUBLIC_STORAGE_BLOCK",
        topic="Cloud Storage Public Access Block",
        required_any_tags=("public_access_blocked",),
        blocking_tags=(
            "public_access_partial",
            "public_access_bucket_uncovered",
            "s3_pab_bucket_unmatched",
            "s3_public_acl",
            "terraform_parse_incomplete",
            "terraform_json_unsupported",
        ),
        verified_intro="All four `aws_s3_bucket_public_access_block` flags were detected as `true` for all checked S3 buckets in Terraform.",
        andon_missing_reason="No complete S3 Public Access Block configuration was detected in Terraform `resource` blocks in production paths (module arguments and module contents are not evaluated).",
        andon_blocked_reason="Public S3 ACL, partial Public Access Block, uncovered S3 bucket, or incomplete Terraform parsing blocked verification.",
        checklist=(
            "Enable all four `aws_s3_bucket_public_access_block` flags (`block_public_acls`, `block_public_policy`, `ignore_public_acls`, `restrict_public_buckets`) for every bucket or at the account level.",
        ),
    ),
    _RubricRule(
        rule_id="CONTAINER_NON_ROOT",
        topic="Non-Root Container Execution",
        required_any_tags=("container_non_root",),
        blocking_tags=("container_runs_as_root", "container_user_unresolved", "dockerfile_parse_incomplete"),
        verified_intro="Non-root final-stage `USER` directives were detected in scanned Dockerfiles.",
        andon_missing_reason="No Dockerfile with a non-root `USER` directive was found in production paths.",
        andon_blocked_reason="Dockerfile sets a root/admin USER, omits a final-stage USER directive (base image default not evaluated), uses an unresolved USER variable, or failed Dockerfile parsing.",
        checklist=(
            "Add a non-privileged OS user and set a final `USER` directive in every production Dockerfile.",
        ),
    ),
    _RubricRule(
        rule_id="CONTAINER_PINNED_IMAGE",
        topic="Pinned Container Base Images",
        required_any_tags=("container_image_pinned",),
        blocking_tags=("container_image_unpinned", "container_image_unresolved", "dockerfile_parse_incomplete"),
        verified_intro="Explicit version tags (mutable) or `@sha256:` digests were detected on all scanned Dockerfile `FROM` / external `--from=` references.",
        andon_missing_reason="No Dockerfile base image pinning evidence was found in production paths.",
        andon_blocked_reason="One or more Dockerfile image references use `:latest`, a flavor/channel tag, an invalid digest, an unresolved `ARG` variable, omit a numeric version tag/digest, or failed Dockerfile parsing.",
        checklist=(
            "Pin all Dockerfile `FROM` base images to exact version tags and/or `@sha256:` digests (prefer `@sha256:` digests for immutability).",
        ),
    ),
    _RubricRule(
        rule_id="NETWORK_SG_RESTRICTED",
        topic="Network Firewall / Security Group Restrictions",
        required_any_tags=("network_sg_restricted",),
        blocking_tags=(
            "unrestricted_admin_ingress",
            "security_group_unresolved_ingress",
            "unrestricted_non_web_ingress",
            "unrestricted_icmp_ingress",
            "sg_module_present",
            "module_port_cidr_args",
            "module_open_world_cidr",
            "network_firewall_type_unevaluated",
            "network_rule_unsupported_type",
            "terraform_parse_incomplete",
            "terraform_json_unsupported",
        ),
        verified_intro="Checked literal inline Terraform security group ingress blocks show no open-world CIDR exposure on ports other than 80/443 (remote Terraform module contents are not evaluated).",
        andon_missing_reason="No Terraform security group definitions with literal inline ingress blocks were detected in production paths (or standalone rules/SG modules are present).",
        andon_blocked_reason="Security group exposes admin/DB or non-web ports to open-world CIDRs, contains unresolved/unsupported firewall rules, or Terraform parsing was incomplete.",
        checklist=(
            "Restrict SSH/database and non-web ingress CIDR ranges to private VPC subnets or bastion/SSM access, and review dynamic/variable-driven or non-AWS firewall rules manually.",
        ),
    ),
    _RubricRule(
        rule_id="AUTH_JWT_OAUTH",
        topic="API Authentication (JWT / OAuth2)",
        required_any_tags=("auth_jwt_oauth",),
        blocking_tags=("insecure_jwt_verification", "jwt_verification_unresolved", "python_parse_failed", "file_analysis_failed"),
        verified_intro="Token-based authentication patterns (JWT decoding or referenced OAuth2/HTTPBearer schemes) were detected in application code.",
        andon_missing_reason="No JWT or OAuth2 authentication enforcement was detected in production paths. Only Python authentication patterns are evaluated; JavaScript/TypeScript authentication middleware is not.",
        andon_blocked_reason="Insecure or unresolved JWT verification options/algorithms (or Python AST parse failures) blocked authentication verification.",
        checklist=(
            "Enforce cryptographic signature verification and explicit non-`none` algorithms on all JWT decode paths.",
            "Implement JWT/OAuth2 verification middleware on all protected API routes.",
        ),
    ),
    _RubricRule(
        rule_id="RBAC_ENFORCED",
        topic="Role-Based Access Control (RBAC)",
        required_any_tags=("rbac_enforced",),
        blocking_tags=("python_parse_failed", "file_analysis_failed"),
        verified_intro="Applied Role-Based Access Control (RBAC) guard patterns were detected in application code.",
        andon_missing_reason="No explicit RBAC guard or role enforcement pattern was detected in production paths. Only Python role checks are evaluated; JavaScript/TypeScript role middleware is not.",
        andon_blocked_reason="Python AST parse failure prevented complete RBAC verification.",
        checklist=(
            "Document and enforce RBAC role checks across privileged API endpoints.",
        ),
    ),
    _RubricRule(
        rule_id="AUDIT_LOGGING_RETENTION",
        topic="Log Group Retention Policy (IaC)",
        required_any_tags=("log_retention_configured",),
        blocking_tags=(
            "log_retention_too_short",
            "log_retention_omitted",
            "log_retention_unresolved",
            "terraform_parse_incomplete",
            "terraform_json_unsupported",
        ),
        verified_intro="Log group retention (>= 30 days) patterns were detected across all checked IaC log groups.",
        andon_missing_reason="No explicit IaC log group retention policy (`retention_in_days >= 30`) was detected in Terraform `resource` blocks in production paths (module arguments and module contents are not evaluated).",
        andon_blocked_reason="One or more IaC log groups specify `retention_in_days` below 30 days, use non-literal retention values, or Terraform parsing was incomplete.",
        checklist=(
            "Configure explicit CloudWatch / SIEM log retention periods (>= 30 days; e.g., 90–365 days) in IaC and verify what events are logged.",
        ),
    ),
    _RubricRule(
        rule_id="AUTOMATED_BACKUPS",
        topic="Automated Backups & Object Versioning",
        required_any_tags=("backup_configured", "versioning_enabled"),
        blocking_tags=(
            "backup_disabled",
            "backup_retention_default",
            "versioning_disabled",
            "s3_versioning_bucket_unmatched",
            "backup_unresolved",
            "terraform_parse_incomplete",
            "terraform_json_unsupported",
        ),
        verified_intro="Database `backup_retention_period > 0` and/or `Enabled` S3 object versioning patterns were detected across all checked IaC resources.",
        andon_missing_reason="No automated backup retention or storage versioning configuration was found in Terraform `resource` blocks in production paths (module arguments and module contents are not evaluated).",
        andon_blocked_reason="One or more databases disable backups (`backup_retention_period = 0`), buckets disable/suspend versioning, use non-literal values, or Terraform parsing was incomplete.",
        checklist=(
            "Enable `backup_retention_period > 0` on managed databases and `Enabled` object versioning on critical buckets.",
        ),
    ),
)

_RULES_BY_ID: dict[str, _RubricRule] = {rule.rule_id: rule for rule in _RUBRIC_RULES}
_BUILTIN_BY_ID: dict[str, QuestionItem] = {q.id: q for q in DEFAULT_QUESTIONS}

# Explicit ID -> rule mapping for built-in starter baseline questions ONLY (AP-01..AP-30).
# Arbitrary CSV questions NEVER qualify for PATTERN_FOUND via keyword matching (D3 / S5).
_BUILTIN_QUESTION_RULES: dict[str, tuple[str, ...]] = {
    "AP-01": ("LLM_ZDR_OPT_OUT",),
    "AP-02": ("LLM_ENTERPRISE_ENDPOINT",),
    "AP-03": ("SUBPROCESSOR_INVENTORY",),
    "AP-04": ("SECRET_HYGIENE",),
    "AP-05": ("HUMAN_OPERATIONAL_REVIEW",),
    "AP-06": ("DPA_LEGAL_CONTRACT",),
    "AP-07": ("MCP_INPUT_SCHEMA",),
    "AP-08": ("MCP_TOOL_ANNOTATIONS",),
    "AP-09": ("NO_DANGEROUS_EXEC",),
    "AP-10": ("HUMAN_OPERATIONAL_REVIEW",),
    "AP-11": ("ENCRYPTION_AT_REST_KMS",),
    "AP-12": ("KMS_KEY_ROTATION",),
    "AP-13": ("ENCRYPTION_IN_TRANSIT_TLS",),
    "AP-14": ("PUBLIC_STORAGE_BLOCK",),
    "AP-15": ("RIGHT_TO_ERASURE_SLA",),
    "AP-16": ("HUMAN_OPERATIONAL_REVIEW",),
    "AP-17": ("CONTAINER_NON_ROOT",),
    "AP-18": ("CONTAINER_PINNED_IMAGE",),
    "AP-19": ("HUMAN_OPERATIONAL_REVIEW",),
    "AP-20": ("NETWORK_SG_RESTRICTED",),
    "AP-21": ("AUTH_JWT_OAUTH",),
    "AP-22": ("RBAC_ENFORCED",),
    "AP-23": ("HUMAN_OPERATIONAL_REVIEW",),
    "AP-24": ("OFFBOARDING_ACCESS_REVIEW",),
    "AP-25": ("AUDIT_LOGGING_RETENTION",),
    "AP-26": ("AUTOMATED_BACKUPS",),
    "AP-27": ("INCIDENT_RESPONSE_BCDR",),
    "AP-28": ("SOC2_ISO_CERT",),
    "AP-29": ("PENTEST_REPORT",),
    "AP-30": ("INCIDENT_RESPONSE_BCDR",),
}

# Lightweight topic hints used ONLY to attach non-authoritative reference facts on custom ANDON_STOP questions.
_CUSTOM_REFERENCE_HINTS: tuple[tuple[re.Pattern[str], tuple[str, ...]], ...] = (
    (re.compile(r"\b(llm|openai|anthropic|bedrock|vertex|model|ai)\b", re.I), ("llm_sdk_detected", "llm_response_storage_disabled")),
    (re.compile(r"\b(subprocessor|vendor|third[\s-]*party|dependenc)\b", re.I), ("subprocessors_inventory",)),
    (re.compile(r"\b(secret|credential|api\s+key|password|token)\b", re.I), ("hardcoded_secret_detected", "secret_manager_used", "secret_management_env_only")),
    (re.compile(r"\b(mcp|tool|agent|schema)\b", re.I), ("mcp_tool_defined", "mcp_input_schema", "mcp_tool_annotations")),
    (re.compile(r"\b(eval|exec|shell|subprocess|command)\b", re.I), ("dangerous_execution", "no_dangerous_exec_detected")),
    (re.compile(r"\b(encrypt|kms|aes|tls|https|hsts|ssl)\b", re.I), ("kms_managed_key", "kms_key_rotation", "s3_encryption", "db_encryption", "tls_enforced")),
    (re.compile(r"\b(bucket|s3|storage|public)\b", re.I), ("public_access_blocked", "public_access_partial")),
    (re.compile(r"\b(docker|container|image|root)\b", re.I), ("container_non_root", "container_runs_as_root", "container_image_pinned", "container_image_unpinned")),
    (re.compile(r"\b(firewall|security\s+group|ingress|port|ssh)\b", re.I), ("network_sg_restricted", "unrestricted_admin_ingress")),
    (re.compile(r"\b(jwt|oauth|auth|rbac|role)\b", re.I), ("auth_jwt_oauth", "insecure_jwt_verification", "rbac_enforced")),
    (re.compile(r"\b(log|audit|retention|backup|versioning)\b", re.I), ("log_retention_configured", "audit_logging", "backup_configured", "versioning_enabled")),
)


def load_questions(csv_path: str | Path | None) -> list[QuestionItem]:
    """Load buyer questionnaire from CSV, or fall back to built-in 30-question AI/SaaS starter baseline."""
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

    if not items:
        raise ValueError(f"Questionnaire CSV contains no question rows: {path}")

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


def _count_parse_failed_files(pf_facts: list[Fact]) -> int:
    """R9-19 & R10-5: Count unique failed files using full `parse_failed_files_count` (never truncated preview length)."""
    file_level_paths: set[str] = set()
    scan_level_total = 0
    for f in pf_facts:
        if f.file_path:
            file_level_paths.add(f.file_path)
        else:
            cnt = f.metadata.get("parse_failed_files_count")
            if isinstance(cnt, int) and cnt > 0:
                scan_level_total += cnt
            else:
                meta_list = f.metadata.get("parse_failed_files")
                scan_level_total += len(meta_list) if isinstance(meta_list, list) and meta_list else 1
    total = len(file_level_paths) + scan_level_total
    return total if total > 0 else len(pf_facts)


def _count_unique_blocking_sites(facts_seq: list[Fact]) -> int:
    """R11-17: Count unique blocking sites deduplicated by (file_path, line_start, resource/module)."""
    keys: set[tuple[str, int, str]] = set()
    for f in facts_seq:
        res = str(f.metadata.get("resource") or f.metadata.get("module") or "")
        keys.add((f.file_path, f.line_start, res))
    return len(keys)


def _format_citation_refs(facts: list[Fact], limit: int = 4, *, dedup_locations: bool = False) -> str:
    items = facts
    if dedup_locations:
        seen_locs: set[tuple[str, int, int]] = set()
        deduped: list[Fact] = []
        for f in facts:
            loc_k = (f.file_path, f.line_start, f.line_end)
            if loc_k in seen_locs:
                continue
            seen_locs.add(loc_k)
            deduped.append(f)
        items = deduped
    refs = []
    for f in items[:limit]:
        if not f.file_path:
            refs.append(f"scan-level ({f.fact_id})")
        else:
            loc = f"{f.file_path}:{f.line_start}" if f.line_start == f.line_end else f"{f.file_path}:{f.line_start}-{f.line_end}"
            refs.append(f"`{loc}` ({f.fact_id})")
    extra = len(items) - limit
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
            f"Identified {len(vendors)} external vendor(s) ({vendor_preview}) across {len(manifests)} dependency manifest(s) (known-SDK catalog only)."
        )

    if "LLM_ENTERPRISE_ENDPOINT" in rule_ids:
        providers: list[str] = []
        if any("aws_bedrock" in f.control_tags for f in dedup_facts):
            providers.append("AWS Bedrock")
        if any(f.metadata.get("vertexai") or "google_vertex_ai" in f.control_tags for f in dedup_facts):
            providers.append("Google Cloud Vertex AI")
        if any("azure_openai" in f.control_tags for f in dedup_facts):
            providers.append("Azure OpenAI")
        if providers:
            clauses.append(f"Detected SDKs: {', '.join(providers)}.")

    if "SUBPROCESSOR_INVENTORY" in rule_ids:
        distinct_known = len({s.package.lower() for s in scan.subprocessors})
        manifest_entries = len(scan.subprocessors)
        unclassified_count = int(scan.stats.get("unclassified_manifest_packages_count", 0))
        clauses.append(
            f"Matched {distinct_known} distinct known-SDK package(s) ({manifest_entries} manifest entries); "
            f"{unclassified_count} other distinct third-party package(s) in manifests are not classified."
        )

    if "SECRET_HYGIENE" in rule_ids:
        env_reads = max((int(f.metadata.get("env_secret_reads", 0)) for f in dedup_facts), default=0)
        has_sm = any("secret_manager_used" in f.control_tags for f in dedup_facts)
        files_scanned = int(scan.repository.get("files_scanned", 0))
        excl_dirs = int(scan.stats.get("excluded_dirs_count", 0))
        parts = [f"scanned {files_scanned} file(s) with {excl_dirs} excluded directory/directories"]
        if env_reads > 0:
            parts.append(f"{env_reads} environment/secrets lookup(s)")
        if has_sm:
            parts.append("cloud Secrets Manager client")
        clauses.append(f"Key controls: {', '.join(parts)}.")

    if "MCP_INPUT_SCHEMA" in rule_ids or "MCP_TOOL_ANNOTATIONS" in rule_ids:
        total_tools = sum(1 for f in scan.facts if "mcp_tool_defined" in f.control_tags)
        schema_count = sum(1 for f in dedup_facts if "mcp_input_schema" in f.control_tags)
        ann_count = sum(1 for f in dedup_facts if "mcp_tool_annotations" in f.control_tags)
        file_count = len({f.file_path for f in dedup_facts})
        denom = f" of {total_tools}" if total_tools >= max(schema_count, ann_count) and total_tools > 0 else ""
        parts = []
        if "MCP_INPUT_SCHEMA" in rule_ids and schema_count:
            parts.append(
                f"{schema_count}{denom} detected tool registration(s) with an input schema "
                "(literal inputSchema, or a typed Python signature from which the SDK derives one)"
            )
        if "MCP_TOOL_ANNOTATIONS" in rule_ids and ann_count:
            parts.append(f"{ann_count}{denom} detected tool registration(s) declare `readOnlyHint` / `destructiveHint`")
        if parts:
            clauses.append(f"Found {' and '.join(parts)} across {file_count} production source file(s).")

    if "NO_DANGEROUS_EXEC" in rule_ids:
        audited = max(
            (int(f.metadata.get("code_files_audited", f.metadata.get("python_files_audited", 0))) for f in dedup_facts),
            default=0,
        )
        failed = int(scan.stats.get("parse_failed_files_count", 0))
        if audited:
            clauses.append(f"Parsed {audited} file(s), parse failed {failed}, languages: Python / JS-TS.")

    def _res_dir(fp: str) -> str:
        return fp.rsplit("/", 1)[0] if "/" in fp else ""

    def _unique_dir_res(facts_seq: list[Fact]) -> list[tuple[str, str]]:
        seen_dr: set[tuple[str, str]] = set()
        out_dr: list[tuple[str, str]] = []
        for f in facts_seq:
            r = str(f.metadata.get("resource") or "")
            if not r:
                continue
            pair = (_res_dir(f.file_path), r)
            if pair not in seen_dr:
                seen_dr.add(pair)
                out_dr.append(pair)
        out_dr.sort()
        return out_dr

    def _format_dir_res_labels(pairs: list[tuple[str, str]]) -> list[str]:
        counts: dict[str, int] = {}
        for _, r in pairs:
            counts[r] = counts.get(r, 0) + 1
        return [f"{d}/{r}" if (d and counts[r] > 1) else r for d, r in pairs]

    if "ENCRYPTION_AT_REST_KMS" in rule_ids:
        enc_pairs = _unique_dir_res(dedup_facts)
        layers: list[str] = []
        if any("kms_managed_key" in f.control_tags for f in dedup_facts):
            layers.append("cloud KMS key management")
        if any("s3_encryption" in f.control_tags for f in dedup_facts):
            algos = sorted({str(f.metadata["algorithm"]) for f in dedup_facts if f.metadata.get("algorithm")})
            layers.append(f"S3 server-side encryption ({', '.join(algos)})" if algos else "S3 server-side encryption")
        if any("db_encryption" in f.control_tags for f in dedup_facts):
            layers.append("managed database storage encryption")
        if layers:
            n_enc = len(enc_pairs) or len(dedup_facts)
            clauses.append(
                f"Declared in Terraform: {n_enc} resource(s) of the checked types "
                f"(aws_s3_bucket_server_side_encryption_configuration, aws_s3_bucket inline SSE, aws_db_instance, aws_rds_cluster): {', '.join(layers)}."
            )

    if "KMS_KEY_ROTATION" in rule_ids:
        kms_pairs = _unique_dir_res(dedup_facts)
        if kms_pairs:
            kms_labels = _format_dir_res_labels(kms_pairs)
            clauses.append(
                f"Declared in Terraform: annual key rotation enabled on {len(kms_pairs)} checked KMS key resource(s) "
                f"({', '.join(f'`{r}`' for r in kms_labels[:3])})."
            )

    if "ENCRYPTION_IN_TRANSIT_TLS" in rule_ids:
        tls_controls: list[str] = []
        matched_kinds: list[str] = []
        for f in dedup_facts:
            res_str = str(f.metadata.get("resource") or "")
            mw_str = str(f.metadata.get("middleware") or "")
            hdr_str = str(f.metadata.get("header") or "")
            setting_str = str(f.metadata.get("setting") or "")
            if f.metadata.get("tls_policy"):
                tls_controls.append(f"`{f.metadata['tls_policy']}`")
            elif mw_str:
                tls_controls.append(f"`{mw_str}`")
            elif hdr_str:
                tls_controls.append(f"`{hdr_str}`")
            elif setting_str:
                tls_controls.append(f"`{setting_str}`")
            if res_str:
                res_kind = res_str.split(".", 1)[0]
                k_label = f"Terraform {res_kind}"
                if k_label not in matched_kinds:
                    matched_kinds.append(k_label)
            elif mw_str == "helmet":
                if "Express helmet" not in matched_kinds:
                    matched_kinds.append("Express helmet")
            elif mw_str:
                if "Python HTTPS/HSTS middleware" not in matched_kinds:
                    matched_kinds.append("Python HTTPS/HSTS middleware")
            elif hdr_str:
                if "Python HSTS header" not in matched_kinds:
                    matched_kinds.append("Python HSTS header")
            elif setting_str:
                if "Django HTTPS/HSTS settings" not in matched_kinds:
                    matched_kinds.append("Django HTTPS/HSTS settings")
        unique_tls = list(dict.fromkeys(tls_controls))
        if unique_tls:
            kinds_note = f" in {', '.join(matched_kinds)}" if matched_kinds else ""
            clauses.append(
                f"Declared across checked TLS/HTTPS controls ({len(dedup_facts)} matched{kinds_note}): "
                f"{', '.join(unique_tls[:4])}."
            )

    if "PUBLIC_STORAGE_BLOCK" in rule_ids:
        buckets = _unique_dir_res(dedup_facts)
        if buckets:
            clauses.append(
                f"Declared in Terraform: all 4 public-access block flags enabled on {len(buckets)} checked storage policy resource(s)."
            )

    if "CONTAINER_NON_ROOT" in rule_ids:
        users = list(dict.fromkeys(str(f.metadata["user"]) for f in dedup_facts if f.metadata.get("user")))
        df_count = len({f.file_path for f in dedup_facts})
        if users:
            user_str = ", ".join(f"`USER {u}`" for u in users[:4])
            clauses.append(f"Final-stage USER is non-root ({user_str}) across {df_count} Dockerfile(s).")

    if "CONTAINER_PINNED_IMAGE" in rule_ids:
        images = list(dict.fromkeys(str(f.metadata["image"]) for f in dedup_facts if f.metadata.get("image")))
        df_count = len({f.file_path for f in dedup_facts})
        if images:
            sample = ", ".join(f"`{img}`" for img in images[:3])
            suffix = f" (+{len(images) - 3} more)" if len(images) > 3 else ""
            clauses.append(
                f"Found {len(dedup_facts)} base image reference(s) with an explicit tag or digest ({sample}{suffix}) across {df_count} Dockerfile(s)."
            )

    if "NETWORK_SG_RESTRICTED" in rule_ids:
        sgs = _unique_dir_res(dedup_facts)
        total_ing = sum(int(f.metadata.get("ingress_count", 0)) for f in dedup_facts)
        total_sgs = int(scan.stats.get("tf_security_groups_total", len(sgs)))
        sg_label = f"{len(sgs)} of {total_sgs}" if total_sgs > len(sgs) else str(len(sgs))
        used_var_default = any(f.metadata.get("resolved_from_var_default") for f in dedup_facts)
        if sgs:
            ing_kind = (
                "inline ingress block(s) (resolved from variable default)"
                if used_var_default
                else "literal inline ingress block(s)"
            )
            clauses.append(
                f"Checked {total_ing} {ing_kind} across {sg_label} Terraform aws_security_group resource(s): "
                "no open-world CIDR exposure on ports other than 80/443."
            )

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
            clauses.append(f"Detected: {' and '.join(parts)}.")

    if "AUDIT_LOGGING_RETENTION" in rule_ids:
        lg_items: list[tuple[str, str, int | None, bool]] = []
        seen_lg_keys: set[tuple[str, str]] = set()
        for f in dedup_facts:
            days_val = f.metadata.get("retention_in_days")
            if days_val is not None:
                d_key = _res_dir(f.file_path)
                r_key = str(f.metadata.get("resource") or f.fact_id)
                if (d_key, r_key) in seen_lg_keys:
                    continue
                seen_lg_keys.add((d_key, r_key))
                lg_name = str(f.metadata.get("log_group_name") or f.metadata.get("resource") or "log_group")
                is_indef = bool(f.metadata.get("indefinite") or days_val == 0)
                lg_items.append((d_key, lg_name, days_val, is_indef))
        if lg_items:
            name_counts: dict[str, int] = {}
            for _, nm, _, _ in lg_items:
                name_counts[nm] = name_counts.get(nm, 0) + 1
            lg_entries: list[str] = []
            for d_key, nm, days_val, is_indef in lg_items:
                disp = f"{d_key}: {nm}" if (d_key and name_counts[nm] > 1) else nm
                if is_indef:
                    lg_entries.append(f"never expire (explicit): `{disp}`")
                else:
                    lg_entries.append(f"{days_val} days: `{disp}`")
            clauses.append(
                f"Log group retention is defined in IaC ({', '.join(lg_entries)}; {len(lg_entries)} checked log group(s))."
            )

    if "AUTOMATED_BACKUPS" in rule_ids:
        bkp_days = sorted({int(f.metadata["backup_retention_days"]) for f in dedup_facts if f.metadata.get("backup_retention_days")})
        has_ver = any("versioning_enabled" in f.control_tags for f in dedup_facts)
        parts = []
        if bkp_days:
            parts.append(f"{'/'.join(str(d) for d in bkp_days)}-day automated DB backups")
        if has_ver:
            parts.append("S3 object versioning")
        if parts:
            n_bkp = len(dedup_facts)
            clauses.append(f"Declared in Terraform: {n_bkp} checked resilience resource(s) ({', '.join(parts)}).")

    if any(f.metadata.get("conditional_count") is True for f in dedup_facts):
        clauses.append("(conditional: count)")

    return " ".join(clauses)


def _find_related_reference_facts(question_text: str, scan: ScanResult) -> list[Fact]:
    """Find potentially related facts for manual review ONLY (never used for PATTERN_FOUND)."""
    candidate_tags: set[str] = set()
    for pat, tags in _CUSTOM_REFERENCE_HINTS:
        if pat.search(question_text):
            candidate_tags.update(tags)
    if not candidate_tags:
        return []
    related: list[Fact] = []
    seen_ids: set[str] = set()
    for fact in scan.facts:
        if fact.fact_id not in seen_ids and any(tag in candidate_tags for tag in fact.control_tags):
            seen_ids.add(fact.fact_id)
            related.append(fact)
            if len(related) >= 6:
                break
    return related


def _evaluate_question_offline(item: QuestionItem, scan: ScanResult) -> EvaluatedQuestion:
    """Deterministically evaluate one question against scan facts using strict Jidoka rules.

    D3 / S5 rule: PATTERN_FOUND (PATTERN FOUND IN CODE) is permitted ONLY when `item.id` AND
    `item.question` exactly match a built-in starter baseline question mapped to an explicit rule.
    Any custom CSV question that does not match a built-in ID + wording ALWAYS halts as ANDON_STOP.
    """
    builtin = _BUILTIN_BY_ID.get(item.id)
    is_exact_builtin = builtin is not None and item.question.strip() == builtin.question.strip()

    if not is_exact_builtin:
        related_facts = _find_related_reference_facts(item.question, scan)
        reason = (
            "Custom questionnaire item does not exactly match a built-in starter baseline ID and wording. "
            "Automated pattern matching is restricted to exact built-in starter questions; review manually."
        )
        if related_facts:
            refs = _format_citation_refs(related_facts)
            reason += f" Potentially related detected facts (reference only, not verification): {refs}."
        return EvaluatedQuestion(
            id=item.id,
            category=item.category,
            question=item.question,
            status="ANDON_STOP",
            matcher_mode="deterministic_offline",
            matched_rule="CUSTOM_QUESTION_MANUAL_REVIEW",
            answer_draft=f"[HUMAN ACTION REQUIRED] {reason}",
            andon_reason=reason,
            human_action_checklist=[
                "Review the exact buyer question requirements against internal policies, architecture, and code.",
                "Inspect any potentially related detected facts below as reference only before drafting your response.",
            ],
            citations=[_fact_to_citation(f) for f in related_facts],
        )

    rule_ids = _BUILTIN_QUESTION_RULES.get(item.id, ())

    # Step 1: Check explicit human-attestation mapping for this built-in ID
    for rid in rule_ids:
        human_rule = _HUMAN_ATTESTATION_RULES.get(rid)
        if human_rule is not None:
            return EvaluatedQuestion(
                id=item.id,
                category=item.category,
                question=item.question,
                status="ANDON_STOP",
                matcher_mode="deterministic_offline",
                matched_rule=human_rule.rule_id,
                answer_draft=f"[HUMAN ACTION REQUIRED] {human_rule.reason}",
                andon_reason=human_rule.reason,
                human_action_checklist=list(human_rule.checklist),
                citations=[],
            )

    # Step 2: Evaluate explicit technical control rule(s) mapped to this built-in ID
    matched_rules = [_RULES_BY_ID[rid] for rid in rule_ids if rid in _RULES_BY_ID]

    if matched_rules:
        all_verified_facts: list[Fact] = []
        all_blocking_facts: list[Fact] = []
        missing_reasons: list[str] = []
        blocked_reasons: list[str] = []
        combined_checklist: list[str] = []
        verified_intros: list[str] = []

        for rule in matched_rules:
            if rule.always_andon:
                ref_facts = [
                    f for f in scan.facts if any(tag in f.control_tags for tag in rule.reference_tags)
                ]
                flagged = [
                    f for f in ref_facts if any(tag in f.control_tags for tag in rule.blocking_tags)
                ]
                if rule.rule_id == "NO_DANGEROUS_EXEC":
                    # R6-4 & R6-5: Assemble AP-09 reason and checklist strictly from actually observed facts
                    exec_facts = [
                        f for f in flagged if "dangerous_execution" in f.control_tags or "exec_surface" in f.control_tags
                    ]
                    incomp_facts = [f for f in flagged if "exec_analysis_incomplete" in f.control_tags]
                    pf_facts = [
                        f for f in flagged
                        if "python_parse_failed" in f.control_tags or "file_analysis_failed" in f.control_tags
                    ]
                    has_shell_true = any("shell=True" in f.summary for f in exec_facts)
                    parse_failed_total = int(scan.stats.get("parse_failed_files_count", 0))

                    dyn_checklist: list[str] = [
                        "Perform manual code review to confirm no unmodeled execution paths exist.",
                    ]
                    if exec_facts:
                        dyn_checklist.append(
                            "Review each flagged call site listed below for sandboxing and argument allow-listing."
                        )
                    if has_shell_true:
                        dyn_checklist.append(
                            "Remove `shell=True` and replace dynamic execution with parameterized safe APIs."
                        )
                    if parse_failed_total > 0 or pf_facts:
                        dyn_checklist.append("Fix or manually review files that failed parsing or analysis.")

                    if flagged:
                        refs = _format_citation_refs(flagged)
                        r_parts: list[str] = []
                        if exec_facts:
                            r_parts.append(
                                f"{len(exec_facts)} enumerated dangerous execution pattern match(es) detected (manual code review required)."
                            )
                        if incomp_facts:
                            r_parts.append(
                                f"Execution pattern analysis was incomplete at {len(incomp_facts)} site(s)."
                            )
                        if pf_facts:
                            r_parts.append(f"{_count_parse_failed_files(pf_facts)} production file(s) failed parsing or analysis.")
                        blocked_reasons.append(f"{' '.join(r_parts)} Flagged evidence: {refs}.")
                        all_blocking_facts.extend(flagged)
                        flagged_ids = {f.fact_id for f in flagged}
                        all_verified_facts.extend([f for f in ref_facts if f.fact_id not in flagged_ids])
                    else:
                        reason_text = rule.andon_missing_reason
                        if ref_facts:
                            refs = _format_citation_refs(ref_facts)
                            reason_text += f" Related code signals (for human review only): {refs}."
                        missing_reasons.append(reason_text)
                        all_verified_facts.extend(ref_facts)
                    combined_checklist.extend(dyn_checklist)
                    continue

                if flagged and rule.andon_blocked_reason:
                    refs = _format_citation_refs(flagged)
                    blocked_reasons.append(f"{rule.andon_blocked_reason} Flagged evidence: {refs}.")
                    all_blocking_facts.extend(flagged)
                    flagged_ids = {f.fact_id for f in flagged}
                    all_verified_facts.extend([f for f in ref_facts if f.fact_id not in flagged_ids])
                else:
                    reason_text = rule.andon_missing_reason
                    if ref_facts:
                        refs = _format_citation_refs(ref_facts)
                        reason_text += f" Related code signals (for human review only): {refs}."
                    missing_reasons.append(reason_text)
                    all_verified_facts.extend(ref_facts)
                combined_checklist.extend(rule.checklist)
                continue

            if rule.rule_id in ("MCP_INPUT_SCHEMA", "MCP_TOOL_ANNOTATIONS"):
                mcp_blocking = [
                    f for f in scan.facts if any(tag in f.control_tags for tag in rule.blocking_tags)
                ]
                if mcp_blocking:
                    refs = _format_citation_refs(mcp_blocking, dedup_locations=True)
                    unres_cnt_f = [f for f in mcp_blocking if "mcp_tool_count_unresolved" in f.control_tags]
                    pf_f = [
                        f for f in mcp_blocking
                        if "python_parse_failed" in f.control_tags or "file_analysis_failed" in f.control_tags
                    ]
                    mb_parts: list[str] = []
                    if unres_cnt_f:
                        mb_parts.append(
                            f"MCP tool count could not be fully resolved statically at {_count_unique_blocking_sites(unres_cnt_f)} site(s)."
                        )
                    if pf_f:
                        mb_parts.append(f"{_count_parse_failed_files(pf_f)} production file(s) failed parsing or analysis.")
                    blocked_reasons.append(f"{' '.join(mb_parts) or rule.andon_blocked_reason} Flagged evidence: {refs}.")
                    all_blocking_facts.extend(mcp_blocking)
                    combined_checklist.extend(rule.checklist)
                    continue
                all_tool_facts = [f for f in scan.facts if "mcp_tool_defined" in f.control_tags]
                total_tools = len(all_tool_facts)
                is_schema_rule = rule.rule_id == "MCP_INPUT_SCHEMA"
                req_tag = "mcp_input_schema" if is_schema_rule else "mcp_tool_annotations"
                unres_tag = "mcp_input_schema_unresolved" if is_schema_rule else "mcp_tool_annotations_unresolved"
                state_key = "schema_state" if is_schema_rule else "annotations_state"

                covered_facts = [f for f in all_tool_facts if req_tag in f.control_tags]
                unresolved_facts = [
                    f
                    for f in all_tool_facts
                    if req_tag not in f.control_tags
                    and (unres_tag in f.control_tags or f.metadata.get(state_key) == "unresolved")
                ]
                unresolved_ids = {f.fact_id for f in unresolved_facts}
                empty_schema_facts = (
                    [
                        f
                        for f in all_tool_facts
                        if req_tag not in f.control_tags
                        and f.fact_id not in unresolved_ids
                        and f.metadata.get("schema_state") == "empty_with_args"
                    ]
                    if is_schema_rule
                    else []
                )
                empty_schema_ids = {f.fact_id for f in empty_schema_facts}
                missing_facts = [
                    f
                    for f in all_tool_facts
                    if req_tag not in f.control_tags
                    and f.fact_id not in unresolved_ids
                    and f.fact_id not in empty_schema_ids
                ]
                if total_tools == 0:
                    missing_reasons.append(rule.andon_missing_reason)
                    combined_checklist.extend(rule.checklist)
                elif unresolved_facts or empty_schema_facts or missing_facts:
                    label = "an input schema" if is_schema_rule else "readOnlyHint/destructiveHint"
                    parts = [f"{len(covered_facts)} of {total_tools} tool registration(s) declare {label}"]
                    if unresolved_facts:
                        unres_preview = unresolved_facts[:10]
                        unres_refs = _format_citation_refs(unres_preview)
                        u_more = f" (+{len(unresolved_facts) - 10} more)" if len(unresolved_facts) > 10 else ""
                        parts.append(
                            f"{len(unresolved_facts)} could not be resolved statically "
                            f"(definition passed by reference or dynamically generated): {unres_refs}{u_more}"
                        )
                        all_blocking_facts.extend(unres_preview)
                    if empty_schema_facts:
                        emp_preview = empty_schema_facts[:10]
                        emp_refs = _format_citation_refs(emp_preview)
                        e_more = f" (+{len(empty_schema_facts) - 10} more)" if len(empty_schema_facts) > 10 else ""
                        parts.append(
                            f"{len(empty_schema_facts)} declare an empty inputSchema ({{}}) while the handler accepts arguments: {emp_refs}{e_more}"
                        )
                        all_blocking_facts.extend(emp_preview)
                    if missing_facts:
                        miss_preview = missing_facts[:10]
                        miss_refs = _format_citation_refs(miss_preview)
                        m_more = f" (+{len(missing_facts) - 10} more)" if len(missing_facts) > 10 else ""
                        parts.append(f"{len(missing_facts)} declare none: {miss_refs}{m_more}")
                        all_blocking_facts.extend(miss_preview)
                    blocked_reasons.append("; ".join(parts) + ".")
                    combined_checklist.extend(rule.checklist)
                else:
                    verified_intros.append(rule.verified_intro)
                    all_verified_facts.extend(covered_facts)
                continue

            blocking_facts = [
                f
                for f in scan.facts
                if any(tag in f.control_tags for tag in rule.blocking_tags)
                and not (
                    rule.rule_id == "ENCRYPTION_IN_TRANSIT_TLS"
                    and f.metadata.get("non_production") is True
                    and set(f.control_tags).intersection(rule.blocking_tags)
                    <= {"tls_verification_disabled", "transit_encryption_disabled", "tls_legacy_protocol"}
                )
                and not (
                    rule.rule_id == "AUTH_JWT_OAUTH"
                    and f.metadata.get("non_production") is True
                    and set(f.control_tags).intersection(rule.blocking_tags) == {"insecure_jwt_verification"}
                )
                and not (
                    rule.rule_id == "CONTAINER_NON_ROOT"
                    and f.metadata.get("non_production") is True
                    and set(f.control_tags).intersection(rule.blocking_tags) <= {"container_runs_as_root", "container_user_unresolved"}
                )
                and not (
                    rule.rule_id == "CONTAINER_PINNED_IMAGE"
                    and f.metadata.get("non_production") is True
                    and set(f.control_tags).intersection(rule.blocking_tags) <= {"container_image_unpinned", "container_image_unresolved"}
                )
            ]
            matching_facts = [
                f
                for f in scan.facts
                if f.signal != "risk" and any(tag in f.control_tags for tag in rule.required_any_tags)
            ]

            if blocking_facts:
                refs = _format_citation_refs(blocking_facts, dedup_locations=True)
                if rule.rule_id == "SECRET_HYGIENE":
                    hardcoded_f = [f for f in blocking_facts if "hardcoded_secret_detected" in f.control_tags]
                    fallback_f = [f for f in blocking_facts if "env_secret_literal_fallback" in f.control_tags]
                    incomplete_f = [f for f in blocking_facts if "scan_coverage_incomplete_for_secrets" in f.control_tags]
                    parse_failed_f = [
                        f for f in blocking_facts
                        if "python_parse_failed" in f.control_tags or "file_analysis_failed" in f.control_tags
                    ]

                    sec_reasons: list[str] = []
                    sec_checklist: list[str] = []
                    if hardcoded_f:
                        sec_reasons.append(
                            f"Potential hardcoded credential/API key pattern detected at {_count_unique_blocking_sites(hardcoded_f)} location(s) in scanned files."
                        )
                        sec_checklist.extend(
                            [
                                "Immediately rotate any exposed credentials detected in source code and purge them from Git history.",
                                "Replace literal secrets with runtime environment variables or cloud Secrets Manager lookups.",
                            ]
                        )
                    if fallback_f:
                        sec_reasons.append(
                            f"An environment lookup for a secret-named variable has a non-empty literal default "
                            f"({_count_unique_blocking_sites(fallback_f)} site(s)); confirm the application fails closed when the variable is unset."
                        )
                        sec_checklist.append(
                            "Confirm whether the non-empty environment default value is intentional, or remove the default so missing credentials fail closed."
                        )
                    if incomplete_f:
                        sec_reasons.append(
                            "Secret scan coverage was incomplete due to truncated long lines (>20,000 chars) or unreadable files."
                        )
                        sec_checklist.append(
                            "Inspect truncated lines and unreadable files manually (or run a dedicated secret scanner) to confirm no credentials are present."
                        )
                    if parse_failed_f:
                        sec_reasons.append(
                            f"{_count_parse_failed_files(parse_failed_f)} production file(s) failed parsing or analysis during secret hygiene inspection."
                        )
                        sec_checklist.append(
                            "Fix or manually review files that failed parsing or analysis to confirm secret handling."
                        )
                    if not sec_reasons:
                        sec_reasons.append(rule.andon_blocked_reason)
                        sec_checklist.extend(rule.checklist)

                    blocked_reasons.append(f"{' '.join(sec_reasons)} Flagged evidence: {refs}.")
                    all_blocking_facts.extend(blocking_facts)
                    all_verified_facts.extend(matching_facts)
                    combined_checklist.extend(sec_checklist)
                    continue

                # R6-2 & R6-5: Assemble blocking reason strictly from actually observed blocking tags (never generic "A, B, or C")
                dyn_parts: list[str] = []
                tf_inc_f = [f for f in blocking_facts if "terraform_parse_incomplete" in f.control_tags]
                tf_json_f = [f for f in blocking_facts if "terraform_json_unsupported" in f.control_tags]
                py_pf_f = [f for f in blocking_facts if "python_parse_failed" in f.control_tags or "file_analysis_failed" in f.control_tags]

                if rule.rule_id == "LLM_ENTERPRISE_ENDPOINT":
                    direct_f = [
                        f for f in blocking_facts
                        if "llm_direct_commercial_client" in f.control_tags or "direct_llm_http_endpoint" in f.control_tags
                    ]
                    if direct_f:
                        if matching_facts:
                            dyn_parts.append(
                                "Both cloud AI endpoint SDKs and other LLM SDK or LangChain/AI SDK-family packages "
                                "(or commercial LLM API hostnames) were detected (mixed routing); static analysis cannot "
                                "tell which path carries production data."
                            )
                        else:
                            dyn_parts.append(
                                "LLM SDK or LangChain/AI SDK-family package usage or commercial LLM API hostnames were "
                                "detected, and no cloud AI endpoint SDK (AWS Bedrock, Google Vertex AI, Azure OpenAI) "
                                "was detected in production paths."
                            )
                    if py_pf_f:
                        dyn_parts.append(f"{_count_parse_failed_files(py_pf_f)} production file(s) failed parsing or analysis during scan.")
                elif rule.rule_id == "SUBPROCESSOR_INVENTORY":
                    missing_f = [f for f in blocking_facts if "sdk_imported_not_in_manifest" in f.control_tags]
                    mf_fail = [f for f in blocking_facts if "manifest_parse_failed" in f.control_tags]
                    if missing_f:
                        missing_sdks = sorted({str(f.metadata.get("sdk", "")) for f in missing_f if f.metadata.get("sdk")})
                        sdk_note = f" Unlisted SDKs: {', '.join(f'`{s}`' for s in missing_sdks)}." if missing_sdks else ""
                        dyn_parts.append(
                            f"{len(missing_f)} cataloged third-party SDK import(s) were missing from scanned dependency manifests.{sdk_note}"
                        )
                    if mf_fail:
                        dyn_parts.append(f"{len(mf_fail)} dependency manifest(s) could not be parsed.")
                    if py_pf_f:
                        dyn_parts.append(f"{_count_parse_failed_files(py_pf_f)} production file(s) failed parsing or analysis during scan.")
                elif rule.rule_id == "ENCRYPTION_AT_REST_KMS":
                    db_unenc = [f for f in blocking_facts if "db_unencrypted_at_rest" in f.control_tags]
                    st_unenc = [f for f in blocking_facts if "storage_unencrypted_at_rest" in f.control_tags]
                    aes_f = [f for f in blocking_facts if "s3_encryption_aes256_no_kms" in f.control_tags]
                    s3_sse_unm = [f for f in blocking_facts if "s3_encryption_bucket_unmatched" in f.control_tags]
                    db_nokms = [f for f in blocking_facts if "db_encryption_no_kms" in f.control_tags]
                    unres_enc = [f for f in blocking_facts if "encryption_at_rest_unresolved" in f.control_tags]
                    uneval_ds = [f for f in blocking_facts if "datastore_type_unevaluated" in f.control_tags]
                    if db_unenc:
                        dyn_parts.append(f"{_count_unique_blocking_sites(db_unenc)} managed database resource(s) do not set `storage_encrypted = true`.")
                    if st_unenc:
                        s3_bare = [f for f in st_unenc if f.metadata.get("resource_type") == "aws_s3_bucket"]
                        other_unenc = [f for f in st_unenc if f.metadata.get("resource_type") != "aws_s3_bucket"]
                        if s3_bare:
                            dyn_parts.append(
                                f"{_count_unique_blocking_sites(s3_bare)} S3 bucket(s) have no KMS encryption configuration in Terraform (the S3 default SSE-S3 applies)."
                            )
                        if other_unenc:
                            dyn_parts.append(
                                f"{_count_unique_blocking_sites(other_unenc)} storage/IaC resource(s) disable encryption at rest or lack server-side encryption."
                            )
                    if aes_f:
                        dyn_parts.append(
                            f"SSE-S3 (AES256) found; the question asks for KMS-managed keys ({len(aes_f)} bucket(s))."
                        )
                    if s3_sse_unm:
                        dyn_parts.append(
                            f"{len(s3_sse_unm)} S3 server-side encryption resource(s) reference their bucket "
                            "through an expression that could not be matched to a bucket statically."
                        )
                    if db_nokms:
                        dyn_parts.append(f"{len(db_nokms)} managed database resource(s) specify an empty or null KMS key reference.")
                    if unres_enc:
                        dyn_parts.append(f"{len(unres_enc)} storage/database resource(s) use non-literal encryption settings.")
                    if uneval_ds:
                        uneval_types = sorted({str(f.metadata.get("resource_type") or f.metadata.get("resource") or "") for f in uneval_ds})
                        types_str = ", ".join(f"`{t}`" for t in uneval_types if t)
                        dyn_parts.append(f"Data-store resource types present that this rule does not evaluate: {types_str}.")
                elif rule.rule_id == "KMS_KEY_ROTATION":
                    rot_off = [f for f in blocking_facts if "kms_key_rotation_disabled" in f.control_tags]
                    if rot_off:
                        dyn_parts.append(f"{len(rot_off)} KMS key resource(s) in IaC do not set annual automatic rotation.")
                elif rule.rule_id == "ENCRYPTION_IN_TRANSIT_TLS":
                    tls_off = [f for f in blocking_facts if "tls_verification_disabled" in f.control_tags]
                    tls_leg = [f for f in blocking_facts if "tls_legacy_protocol" in f.control_tags]
                    tr_off = [f for f in blocking_facts if "transit_encryption_disabled" in f.control_tags]
                    tr_unres = [f for f in blocking_facts if "transit_encryption_unresolved" in f.control_tags]
                    plain_l = [f for f in blocking_facts if "plaintext_listener" in f.control_tags]
                    unres_proto = [f for f in blocking_facts if "lb_listener_protocol_unresolved" in f.control_tags]
                    unres_lb_type = [f for f in blocking_facts if "lb_listener_type_unresolved" in f.control_tags]
                    unres_redir = [f for f in blocking_facts if "lb_listener_redirect_unresolved" in f.control_tags]
                    leg_pol = [f for f in blocking_facts if "tls_policy_legacy" in f.control_tags]
                    omit_pol = [f for f in blocking_facts if "tls_policy_omitted" in f.control_tags]
                    cf_def_cert = [f for f in blocking_facts if "cloudfront_default_certificate_used" in f.control_tags]
                    cf_def_unres = [f for f in blocking_facts if "cloudfront_default_cert_unresolved" in f.control_tags]
                    cf_plain = [f for f in blocking_facts if "cloudfront_plaintext_allowed" in f.control_tags]
                    cf_vpp_unres = [f for f in blocking_facts if "cloudfront_vpp_unresolved" in f.control_tags]
                    mw_off = [f for f in blocking_facts if "tls_middleware_disabled" in f.control_tags]
                    if tls_off:
                        dyn_parts.append(f"TLS certificate verification is disabled at {_count_unique_blocking_sites(tls_off)} location(s).")
                    if tls_leg:
                        dyn_parts.append(f"Legacy TLS protocol version (TLS 1.0/1.1) is configured at {_count_unique_blocking_sites(tls_leg)} location(s).")
                    if tr_off:
                        dyn_parts.append(
                            f"Transit encryption is disabled or not enforced on {_count_unique_blocking_sites(tr_off)} datastore/connection setting(s)."
                        )
                    if tr_unres:
                        dyn_parts.append(
                            f"Transit encryption setting uses a non-literal value on {_count_unique_blocking_sites(tr_unres)} Terraform resource/module(s) and could not be resolved statically."
                        )
                    if plain_l:
                        dyn_parts.append(f"{_count_unique_blocking_sites(plain_l)} load balancer listener(s) accept plaintext HTTP without redirecting to HTTPS.")
                    if unres_proto:
                        dyn_parts.append(f"{_count_unique_blocking_sites(unres_proto)} load balancer listener(s) have a non-literal listener protocol.")
                    if unres_lb_type:
                        dyn_parts.append(
                            f"{_count_unique_blocking_sites(unres_lb_type)} load balancer listener(s) omit `protocol` and `ssl_policy`, "
                            "and their load balancer type could not be resolved statically."
                        )
                    if unres_redir:
                        dyn_parts.append(
                            f"{_count_unique_blocking_sites(unres_redir)} load balancer listener(s) configure a redirect whose target protocol could not be resolved statically."
                        )
                    if leg_pol:
                        dyn_parts.append(f"{_count_unique_blocking_sites(leg_pol)} TLS/CloudFront resource(s) specify a legacy or non-literal TLS policy.")
                    if omit_pol:
                        dyn_parts.append(
                            f"{_count_unique_blocking_sites(omit_pol)} HTTPS/TLS listener(s) or CloudFront distribution(s) omit an explicit TLS policy "
                            "(ssl_policy / minimum_protocol_version not set; provider default applies)."
                        )
                    if cf_def_cert:
                        dyn_parts.append(
                            f"{_count_unique_blocking_sites(cf_def_cert)} CloudFront distribution(s) use the default CloudFront certificate; "
                            "`minimum_protocol_version` is not applied."
                        )
                    if cf_def_unres:
                        dyn_parts.append(
                            f"{_count_unique_blocking_sites(cf_def_unres)} CloudFront distribution(s) use a non-literal `cloudfront_default_certificate` value."
                        )
                    if cf_plain:
                        dyn_parts.append(
                            f"{_count_unique_blocking_sites(cf_plain)} CloudFront distribution(s) set `viewer_protocol_policy` allowing plaintext HTTP."
                        )
                    if cf_vpp_unres:
                        dyn_parts.append(
                            f"{_count_unique_blocking_sites(cf_vpp_unres)} CloudFront distribution(s) omit or use a non-literal `viewer_protocol_policy`."
                        )
                    if mw_off:
                        dyn_parts.append(
                            f"{len(mw_off)} HTTPS/HSTS middleware call(s) disable HTTPS/HSTS or use non-literal options."
                        )
                    if py_pf_f:
                        dyn_parts.append(
                            f"{_count_parse_failed_files(py_pf_f)} production file(s) failed parsing or analysis during scan."
                        )
                elif rule.rule_id == "PUBLIC_STORAGE_BLOCK":
                    pub_acl = [f for f in blocking_facts if "s3_public_acl" in f.control_tags]
                    pab_part = [f for f in blocking_facts if "public_access_partial" in f.control_tags]
                    pab_uncov = [f for f in blocking_facts if "public_access_bucket_uncovered" in f.control_tags]
                    pab_unm = [f for f in blocking_facts if "s3_pab_bucket_unmatched" in f.control_tags]
                    if pub_acl:
                        dyn_parts.append(f"{len(pub_acl)} S3 bucket(s) configure a public ACL.")
                    if pab_part:
                        dyn_parts.append(f"{len(pab_part)} S3 Public Access Block resource(s) are partially configured or use non-literal flags.")
                    if pab_uncov:
                        dyn_parts.append(f"{len(pab_uncov)} S3 bucket(s) lack a complete Public Access Block configuration.")
                    if pab_unm:
                        dyn_parts.append(
                            f"{len(pab_unm)} S3 Public Access Block resource(s) reference their bucket "
                            "through an expression that could not be matched to a bucket statically."
                        )
                elif rule.rule_id == "CONTAINER_NON_ROOT":
                    omitted_u = [f for f in blocking_facts if "container_runs_as_root" in f.control_tags and f.metadata.get("user") in ("unspecified", "omitted")]
                    root_u = [f for f in blocking_facts if "container_runs_as_root" in f.control_tags and f.metadata.get("user") not in ("unspecified", "omitted")]
                    unres_u = [f for f in blocking_facts if "container_user_unresolved" in f.control_tags]
                    df_inc = [f for f in blocking_facts if "dockerfile_parse_incomplete" in f.control_tags]
                    if root_u:
                        dyn_parts.append(f"{len(root_u)} Dockerfile(s) set a root/admin final-stage USER directive.")
                    if omitted_u:
                        dyn_parts.append(f"{len(omitted_u)} Dockerfile(s) have no final-stage USER directive (base image default not evaluated).")
                    if unres_u:
                        dyn_parts.append(f"{len(unres_u)} Dockerfile(s) use an unresolved or malformed final-stage USER directive.")
                    if df_inc:
                        dyn_parts.append(f"{len(df_inc)} Dockerfile(s) could not be completely parsed.")
                elif rule.rule_id == "CONTAINER_PINNED_IMAGE":
                    unpin_f = [f for f in blocking_facts if "container_image_unpinned" in f.control_tags]
                    unres_img = [f for f in blocking_facts if "container_image_unresolved" in f.control_tags]
                    df_inc = [f for f in blocking_facts if "dockerfile_parse_incomplete" in f.control_tags]
                    if unpin_f:
                        imgs = list(dict.fromkeys(str(f.metadata.get("image", "")) for f in unpin_f if f.metadata.get("image")))
                        sample = f" ({', '.join(imgs[:3])})" if imgs else ""
                        dyn_parts.append(
                            f"{len(unpin_f)} base image reference(s) have no leading numeric version in their tag or valid @sha256: digest{sample}."
                        )
                    if unres_img:
                        dyn_parts.append(f"{len(unres_img)} base image reference(s) contain an unresolved ARG variable.")
                    if df_inc:
                        dyn_parts.append(f"{len(df_inc)} Dockerfile(s) could not be completely parsed.")
                elif rule.rule_id == "NETWORK_SG_RESTRICTED":
                    admin_ing = [f for f in blocking_facts if "unrestricted_admin_ingress" in f.control_tags]
                    nonweb_ing = [f for f in blocking_facts if "unrestricted_non_web_ingress" in f.control_tags]
                    icmp_ing = [f for f in blocking_facts if "unrestricted_icmp_ingress" in f.control_tags]
                    unres_ing = [f for f in blocking_facts if "security_group_unresolved_ingress" in f.control_tags]
                    sg_mod = [f for f in blocking_facts if "sg_module_present" in f.control_tags]
                    mod_port_cidr = [f for f in blocking_facts if "module_port_cidr_args" in f.control_tags]
                    mod_world = [f for f in blocking_facts if "module_open_world_cidr" in f.control_tags]
                    uneval_fw = [f for f in blocking_facts if "network_firewall_type_unevaluated" in f.control_tags]
                    if admin_ing:
                        dyn_parts.append(f"{len(admin_ing)} security group/rule(s) expose admin/DB or all ports to an open-world CIDR.")
                    if nonweb_ing:
                        dyn_parts.append(f"{len(nonweb_ing)} security group/rule(s) expose non-web ports to an open-world CIDR.")
                    if icmp_ing:
                        dyn_parts.append(f"{len(icmp_ing)} security group/rule(s) allow ICMP from an open-world CIDR.")
                    if unres_ing:
                        dyn_parts.append(f"{len(unres_ing)} security group/rule(s) contain unresolved ingress CIDR/port attributes.")
                    if sg_mod:
                        dyn_parts.append(
                            "A Terraform module that creates or configures security groups is present; module contents are not evaluated."
                        )
                    if mod_port_cidr:
                        pc_keys = list(
                            dict.fromkeys(
                                str(f.metadata.get("argument") or "")
                                for f in mod_port_cidr
                                if f.metadata.get("argument")
                            )
                        )
                        pc_label = pc_keys[0] if pc_keys else "unknown"
                        dyn_parts.append(
                            f"A Terraform module is called with port/CIDR rule arguments in `{pc_label}`; "
                            "module contents are not evaluated."
                        )
                    if mod_world:
                        keys = list(
                            dict.fromkeys(
                                str(f.metadata.get("argument") or "")
                                for f in mod_world
                                if f.metadata.get("argument")
                            )
                        )
                        key_label = keys[0] if keys else "unknown"
                        dyn_parts.append(
                            f"A Terraform module is called with an open-world CIDR (`0.0.0.0/0` or `::/0`) "
                            f"in argument `{key_label}`; module contents are not evaluated."
                        )
                    if uneval_fw:
                        fw_types = sorted({str(f.metadata.get("resource_type") or f.metadata.get("resource") or "") for f in uneval_fw})
                        fw_str = ", ".join(f"`{t}`" for t in fw_types if t)
                        dyn_parts.append(f"Firewall resource types present that this rule does not evaluate: {fw_str}.")
                elif rule.rule_id == "AUTH_JWT_OAUTH":
                    insec_jwt = [f for f in blocking_facts if "insecure_jwt_verification" in f.control_tags]
                    unres_jwt = [f for f in blocking_facts if "jwt_verification_unresolved" in f.control_tags]
                    if insec_jwt:
                        dyn_parts.append(
                            f"{len(insec_jwt)} JWT decode call(s) disable signature verification or permit `alg=none`."
                        )
                    if unres_jwt:
                        if all(f.metadata.get("unresolved_algorithms") is True for f in unres_jwt):
                            dyn_parts.append('JWT algorithm list is not a literal; confirm it excludes "none".')
                        else:
                            dyn_parts.append(
                                f"{len(unres_jwt)} JWT decode call(s) use non-literal or mutated verification options/algorithms."
                            )
                    if py_pf_f:
                        dyn_parts.append(f"{_count_parse_failed_files(py_pf_f)} production file(s) failed parsing or analysis.")
                elif rule.rule_id == "RBAC_ENFORCED":
                    if py_pf_f:
                        dyn_parts.append(f"{_count_parse_failed_files(py_pf_f)} production file(s) failed parsing or analysis.")
                elif rule.rule_id == "AUDIT_LOGGING_RETENTION":
                    short_lg = [f for f in blocking_facts if "log_retention_too_short" in f.control_tags]
                    omit_lg = [f for f in blocking_facts if "log_retention_omitted" in f.control_tags]
                    unres_lg = [f for f in blocking_facts if "log_retention_unresolved" in f.control_tags]
                    if short_lg:
                        short_days = sorted({int(f.metadata["retention_in_days"]) for f in short_lg if f.metadata.get("retention_in_days") is not None})
                        day_note = f" (found {', '.join(str(d) for d in short_days)} day(s))" if short_days else ""
                        dyn_parts.append(f"{len(short_lg)} IaC log group(s) set `retention_in_days` below 30 days{day_note}.")
                    if omit_lg:
                        dyn_parts.append(
                            f"{len(omit_lg)} log group(s) omit `retention_in_days`; provider default (never expire) applies."
                        )
                    if unres_lg:
                        dyn_parts.append(f"{len(unres_lg)} IaC log group(s) use non-literal `retention_in_days` values.")
                elif rule.rule_id == "AUTOMATED_BACKUPS":
                    bkp_off = [f for f in blocking_facts if "backup_disabled" in f.control_tags]
                    bkp_def = [f for f in blocking_facts if "backup_retention_default" in f.control_tags]
                    ver_miss = [f for f in blocking_facts if "versioning_disabled" in f.control_tags and f.metadata.get("status") == "missing"]
                    ver_off = [f for f in blocking_facts if "versioning_disabled" in f.control_tags and f.metadata.get("status") != "missing"]
                    ver_unm = [f for f in blocking_facts if "s3_versioning_bucket_unmatched" in f.control_tags]
                    bkp_unres = [f for f in blocking_facts if "backup_unresolved" in f.control_tags]
                    if bkp_off:
                        dyn_parts.append(f"{len(bkp_off)} database resource(s) disable automated backups (`backup_retention_period = 0` or omitted on `aws_db_instance`).")
                    if bkp_def:
                        dyn_parts.append(f"{len(bkp_def)} Aurora cluster resource(s) omit `backup_retention_period`; provider default (1 day) applies.")
                    if ver_miss:
                        total_b = int(scan.stats.get("tf_s3_buckets_total", 0))
                        enabled_b = int(scan.stats.get("tf_s3_buckets_versioned_count", 0))
                        ver_note = f" ({enabled_b} of {total_b} S3 bucket(s) configure versioning)" if total_b > 0 else ""
                        dyn_parts.append(f"{len(ver_miss)} S3 bucket(s) do not configure object versioning{ver_note}.")
                    if ver_off:
                        dyn_parts.append(f"{len(ver_off)} S3 bucket(s) suspend or disable object versioning.")
                    if ver_unm:
                        dyn_parts.append(
                            f"{len(ver_unm)} S3 versioning resource(s) reference their bucket "
                            "through an expression that could not be matched to a bucket statically."
                        )
                    if bkp_unres:
                        dyn_parts.append(f"{len(bkp_unres)} backup/versioning resource(s) use non-literal retention or status values.")

                if tf_inc_f:
                    dyn_parts.append(f"Terraform HCL parsing was incomplete on {len(tf_inc_f)} file(s).")
                if tf_json_f:
                    dyn_parts.append(f"{len(tf_json_f)} unsupported `.tf.json` file(s) present.")

                reason_body = " ".join(dyn_parts) if dyn_parts else rule.andon_blocked_reason
                blocked_reasons.append(f"{reason_body} Flagged evidence: {refs}.")
                all_blocking_facts.extend(blocking_facts)
                all_verified_facts.extend(matching_facts)
                combined_checklist.extend(rule.checklist)
            elif matching_facts:
                intro = rule.verified_intro
                if rule.rule_id == "NETWORK_SG_RESTRICTED" and any(
                    f.metadata.get("resolved_from_var_default") for f in matching_facts
                ):
                    intro = (
                        "Checked Terraform security group inline ingress blocks (resolved from variable default) "
                        "show no open-world CIDR exposure on ports other than 80/443 (remote Terraform module contents are not evaluated)."
                    )
                verified_intros.append(intro)
                if rule.rule_id == "SECRET_HYGIENE":
                    # R5-4: Attach concrete file:line env lookup citations alongside scan-level manifest fact
                    env_lookup_facts = [
                        f for f in scan.facts if "secret_management_env_lookup" in f.control_tags
                    ]
                    all_verified_facts.extend(env_lookup_facts)
                all_verified_facts.extend(matching_facts)
            else:
                if rule.rule_id == "SECRET_HYGIENE":
                    client_env_facts = [
                        f for f in scan.facts if "client_exposed_env_only" in f.control_tags
                    ]
                    if client_env_facts:
                        refs = _format_citation_refs(client_env_facts)
                        missing_reasons.append(
                            "The only secret-named environment variables found in production paths use client-exposed prefixes "
                            "(`VITE_*`, `NEXT_PUBLIC_*`, `REACT_APP_*`, `PUBLIC_*`, `EXPO_PUBLIC_*`, `NUXT_PUBLIC_*`, `GATSBY_*`); "
                            f"their values are inlined into the browser bundle and are not counted as secret loading. Reference: {refs}."
                        )
                        all_verified_facts.extend(client_env_facts)
                        combined_checklist.extend(rule.checklist)
                        continue
                if rule.rule_id == "ENCRYPTION_AT_REST_KMS":
                    aes256_facts = [
                        f for f in scan.facts if "s3_encryption_aes256_no_kms" in f.control_tags
                    ]
                    if aes256_facts:
                        refs = _format_citation_refs(aes256_facts)
                        missing_reasons.append(
                            f"SSE-S3 (AES256) found; the question asks for KMS-managed keys. Reference: {refs}."
                        )
                        all_verified_facts.extend(aes256_facts)
                        combined_checklist.extend(rule.checklist)
                        continue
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
            detail = f"{conclusion} {control_summary} Pattern at {refs}."
        else:
            detail = f"{conclusion} Pattern at {refs}."

        return EvaluatedQuestion(
            id=item.id,
            category=item.category,
            question=item.question,
            status="PATTERN_FOUND",
            matcher_mode="deterministic_offline",
            matched_rule=rule_ids_str,
            answer_draft=detail,
            andon_reason=None,
            human_action_checklist=[
                "Confirm that the cited static code/IaC patterns match deployed production configuration before sending this draft externally."
            ],
            citations=[_fact_to_citation(f) for f in dedup_facts],
        )

    # Step 3: Unmatched question -> NEVER guess PATTERN_FOUND; trigger ANDON_STOP
    default_reason = (
        "No deterministic code, AST, or infrastructure-as-code evidence in the repository maps to this "
        "control. Per Aegis-Prep Jidoka policy, unmatched items are halted for human review."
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


def match_questionnaire(
    questions: list[QuestionItem],
    scan: ScanResult,
    *,
    offline: bool = True,
) -> list[EvaluatedQuestion]:
    """Evaluate all questions deterministically offline against extracted scan facts.

    `offline` is retained as a no-op parameter for API compatibility; Aegis-Prep performs
    zero network calls.
    """
    _ = offline
    return [_evaluate_question_offline(q, scan) for q in questions]
