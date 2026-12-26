"""Built-in 30-question AI/SaaS starter baseline."""

from __future__ import annotations

from aegis_prep.models import QuestionItem

DEFAULT_QUESTIONS: tuple[QuestionItem, ...] = (
    # AI & LLM Governance (6)
    QuestionItem(
        id="AP-01",
        category="AI & LLM Governance",
        question="Does the application disable upstream LLM provider training and opt out of data storage/retention on inference calls?",
    ),
    QuestionItem(
        id="AP-02",
        category="AI & LLM Governance",
        question="Are LLM API calls routed through enterprise-managed cloud AI endpoints (such as AWS Bedrock, Google Cloud Vertex AI, or Azure OpenAI)?",
    ),
    QuestionItem(
        id="AP-03",
        category="AI & LLM Governance",
        question="Do you maintain an accurate inventory of third-party AI, cloud, database, and observability SDKs integrated into the codebase?",
    ),
    QuestionItem(
        id="AP-04",
        category="AI & LLM Governance",
        question="Are LLM provider API keys loaded strictly from environment variables or a secrets manager without hardcoded secrets in source code?",
    ),
    QuestionItem(
        id="AP-05",
        category="AI & LLM Governance",
        question="Is prompt injection filtering or automated adversarial red-teaming continuously evaluated against all LLM inputs and outputs?",
    ),
    QuestionItem(
        id="AP-06",
        category="AI & LLM Governance",
        question="Have signed Data Processing Agreements (DPAs) and data-retention addenda been executed with all third-party LLM providers?",
    ),
    # Agent & MCP Tool Security (4)
    QuestionItem(
        id="AP-07",
        category="Agent & MCP Security",
        question="Are AI agent / MCP tools explicitly defined with structured input schemas to constrain tool parameters?",
    ),
    QuestionItem(
        id="AP-08",
        category="Agent & MCP Security",
        question="Do MCP / agent tool definitions declare readOnlyHint and destructiveHint boundary annotations to separate read-only operations from state-mutating actions?",
    ),
    QuestionItem(
        id="AP-09",
        category="Agent & MCP Security",
        question="Does the codebase avoid unsafe dynamic code or arbitrary shell execution primitives (eval, exec, subprocess with shell=True, os.system)?",
    ),
    QuestionItem(
        id="AP-10",
        category="Agent & MCP Security",
        question="Are human-in-the-loop (HITL) approval workflows enforced before any destructive agent action executes in production?",
    ),
    # Data Protection & Encryption (6)
    QuestionItem(
        id="AP-11",
        category="Data Protection & Encryption",
        question="Is customer data encrypted at rest using KMS-managed encryption keys (AES-256 / cloud KMS)?",
    ),
    QuestionItem(
        id="AP-12",
        category="Data Protection & Encryption",
        question="Is automatic annual cryptographic key rotation enabled on KMS keys used for customer data?",
    ),
    QuestionItem(
        id="AP-13",
        category="Data Protection & Encryption",
        question="Is all data in transit encrypted using TLS 1.2 or TLS 1.3 with HTTPS enforcement?",
    ),
    QuestionItem(
        id="AP-14",
        category="Data Protection & Encryption",
        question="Are cloud object storage buckets protected by public access block policies preventing accidental public exposure?",
    ),
    QuestionItem(
        id="AP-15",
        category="Data Protection & Encryption",
        question="Can customer data be permanently deleted within 30 days of contract termination under a verified Right-to-Erasure procedure?",
    ),
    QuestionItem(
        id="AP-16",
        category="Data Protection & Encryption",
        question="Is strict logical or physical multi-tenant isolation enforced and tested across all database queries and vector stores?",
    ),
    # Infrastructure & Container Security (4)
    QuestionItem(
        id="AP-17",
        category="Infrastructure & Containers",
        question="Do production containers execute as a non-root OS user inside the Dockerfile?",
    ),
    QuestionItem(
        id="AP-18",
        category="Infrastructure & Containers",
        question="Are container base images pinned to explicit version tags or SHA-256 digests rather than floating :latest tags?",
    ),
    QuestionItem(
        id="AP-19",
        category="Infrastructure & Containers",
        question="Are container images and software dependencies continuously scanned for CVEs in CI/CD with critical vulnerabilities blocking deployment?",
    ),
    QuestionItem(
        id="AP-20",
        category="Infrastructure & Containers",
        question="Are network firewalls / security groups configured to prevent unrestricted 0.0.0.0/0 administrative access to SSH or database ports?",
    ),
    # Identity & Access Management (4)
    QuestionItem(
        id="AP-21",
        category="Identity & Access Management",
        question="Does the application enforce token-based authentication (JWT or OAuth2) on protected API endpoints?",
    ),
    QuestionItem(
        id="AP-22",
        category="Identity & Access Management",
        question="Is Role-Based Access Control (RBAC) implemented in the application layer to restrict privileged operations?",
    ),
    QuestionItem(
        id="AP-23",
        category="Identity & Access Management",
        question="Does the platform support Enterprise Single Sign-On (SAML 2.0 / OIDC) and mandatory Multi-Factor Authentication (MFA)?",
    ),
    QuestionItem(
        id="AP-24",
        category="Identity & Access Management",
        question="Are production access privileges reviewed quarterly and revoked within 24 hours of employee offboarding?",
    ),
    # Logging, Monitoring & Resilience (3)
    QuestionItem(
        id="AP-25",
        category="Logging & Resilience",
        question="Are security and application audit logs captured with a defined retention period configured in infrastructure-as-code?",
    ),
    QuestionItem(
        id="AP-26",
        category="Logging & Resilience",
        question="Are automated database backups and/or object versioning enabled in infrastructure configuration?",
    ),
    QuestionItem(
        id="AP-27",
        category="Logging & Resilience",
        question="Do you maintain a documented Incident Response Plan with a 24-hour or 72-hour customer breach notification SLA?",
    ),
    # Governance & Compliance (3)
    QuestionItem(
        id="AP-28",
        category="Governance & Compliance",
        question="Does your organization hold a current SOC 2 Type II report or ISO/IEC 27001 certification?",
    ),
    QuestionItem(
        id="AP-29",
        category="Governance & Compliance",
        question="Has an independent third-party penetration test been conducted within the past 12 months with critical findings remediated?",
    ),
    QuestionItem(
        id="AP-30",
        category="Governance & Compliance",
        question="Are annual Business Continuity and Disaster Recovery (BCDR) failover drills performed and documented?",
    ),
)
