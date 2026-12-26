"""Built-in standard CAIQ v4 + AI/Agent Security 30-question baseline."""

from __future__ import annotations

from aegis_prep.models import QuestionItem

DEFAULT_QUESTIONS: tuple[QuestionItem, ...] = (
    # AI & LLM Governance (6)
    QuestionItem(
        id="AI-01",
        category="AI & LLM Governance",
        question="Does the application disable upstream LLM provider training and opt out of data storage/retention (e.g., store=False or Zero Data Retention headers) on inference calls?",
    ),
    QuestionItem(
        id="AI-02",
        category="AI & LLM Governance",
        question="Are LLM API calls routed through enterprise-managed cloud AI endpoints (such as AWS Bedrock, Google Cloud Vertex AI, or Azure OpenAI)?",
    ),
    QuestionItem(
        id="AI-03",
        category="AI & LLM Governance",
        question="Do you maintain an accurate inventory of third-party AI, cloud, database, and observability subprocessors integrated into the codebase?",
    ),
    QuestionItem(
        id="AI-04",
        category="AI & LLM Governance",
        question="Are LLM provider API keys loaded strictly from environment variables or a secrets manager without hardcoded secrets in source code?",
    ),
    QuestionItem(
        id="AI-05",
        category="AI & LLM Governance",
        question="Is prompt injection filtering or automated adversarial red-teaming continuously evaluated against all LLM inputs and outputs?",
    ),
    QuestionItem(
        id="AI-06",
        category="AI & LLM Governance",
        question="Have signed Data Processing Agreements (DPAs) and Zero Data Retention addenda been executed with all third-party LLM providers?",
    ),
    # Agent & MCP Tool Security (4)
    QuestionItem(
        id="MCP-01",
        category="Agent & MCP Security",
        question="Are AI agent / MCP tools explicitly defined with structured input schemas to constrain tool parameters?",
    ),
    QuestionItem(
        id="MCP-02",
        category="Agent & MCP Security",
        question="Do MCP / agent tool definitions declare readOnlyHint and destructiveHint boundary annotations to separate read-only operations from state-mutating actions?",
    ),
    QuestionItem(
        id="MCP-03",
        category="Agent & MCP Security",
        question="Does the codebase avoid unsafe dynamic code or arbitrary shell execution primitives (eval, exec, subprocess with shell=True, os.system)?",
    ),
    QuestionItem(
        id="MCP-04",
        category="Agent & MCP Security",
        question="Are human-in-the-loop (HITL) approval workflows enforced before any destructive agent action executes in production?",
    ),
    # Data Protection & Encryption (6)
    QuestionItem(
        id="DSP-01",
        category="Data Protection & Encryption",
        question="Is customer data encrypted at rest using KMS-managed encryption keys (AES-256 / cloud KMS)?",
    ),
    QuestionItem(
        id="DSP-02",
        category="Data Protection & Encryption",
        question="Is automatic annual cryptographic key rotation enabled on KMS keys used for customer data?",
    ),
    QuestionItem(
        id="DSP-03",
        category="Data Protection & Encryption",
        question="Is all data in transit encrypted using TLS 1.2 or TLS 1.3 with HTTPS enforcement?",
    ),
    QuestionItem(
        id="DSP-04",
        category="Data Protection & Encryption",
        question="Are cloud object storage buckets protected by public access block policies preventing accidental public exposure?",
    ),
    QuestionItem(
        id="DSP-05",
        category="Data Protection & Encryption",
        question="Can customer data be permanently deleted within 30 days of contract termination under a verified Right-to-Erasure procedure?",
    ),
    QuestionItem(
        id="DSP-06",
        category="Data Protection & Encryption",
        question="Is strict logical or physical multi-tenant isolation enforced and tested across all database queries and vector stores?",
    ),
    # Infrastructure & Container Security (4)
    QuestionItem(
        id="INF-01",
        category="Infrastructure & Containers",
        question="Do production containers execute as a non-root OS user inside the Dockerfile?",
    ),
    QuestionItem(
        id="INF-02",
        category="Infrastructure & Containers",
        question="Are container base images pinned to immutable version tags or SHA-256 digests rather than floating :latest tags?",
    ),
    QuestionItem(
        id="INF-03",
        category="Infrastructure & Containers",
        question="Are container images and software dependencies continuously scanned for CVEs in CI/CD with critical vulnerabilities blocking deployment?",
    ),
    QuestionItem(
        id="INF-04",
        category="Infrastructure & Containers",
        question="Are network firewalls / security groups configured to prevent unrestricted 0.0.0.0/0 administrative access to SSH or database ports?",
    ),
    # Identity & Access Management (4)
    QuestionItem(
        id="IAM-01",
        category="Identity & Access Management",
        question="Does the application enforce token-based authentication (JWT or OAuth2) on protected API endpoints?",
    ),
    QuestionItem(
        id="IAM-02",
        category="Identity & Access Management",
        question="Is Role-Based Access Control (RBAC) implemented in the application layer to restrict privileged operations?",
    ),
    QuestionItem(
        id="IAM-03",
        category="Identity & Access Management",
        question="Does the platform support Enterprise Single Sign-On (SAML 2.0 / OIDC) and mandatory Multi-Factor Authentication (MFA)?",
    ),
    QuestionItem(
        id="IAM-04",
        category="Identity & Access Management",
        question="Are production access privileges reviewed quarterly and revoked within 24 hours of employee offboarding?",
    ),
    # Logging, Monitoring & Resilience (3)
    QuestionItem(
        id="LOG-01",
        category="Logging & Resilience",
        question="Are security and application audit logs captured with a defined retention period configured in infrastructure-as-code?",
    ),
    QuestionItem(
        id="LOG-02",
        category="Logging & Resilience",
        question="Are automated database backups and/or object versioning enabled in infrastructure configuration?",
    ),
    QuestionItem(
        id="LOG-03",
        category="Logging & Resilience",
        question="Do you maintain a documented Incident Response Plan with a 24-hour or 72-hour customer breach notification SLA?",
    ),
    # Governance & Compliance (3)
    QuestionItem(
        id="GOV-01",
        category="Governance & Compliance",
        question="Does your organization hold a current SOC 2 Type II report or ISO/IEC 27001 certification?",
    ),
    QuestionItem(
        id="GOV-02",
        category="Governance & Compliance",
        question="Has an independent third-party penetration test been conducted within the past 12 months with critical findings remediated?",
    ),
    QuestionItem(
        id="GOV-03",
        category="Governance & Compliance",
        question="Are annual Business Continuity and Disaster Recovery (BCDR) failover drills performed and documented?",
    ),
)
