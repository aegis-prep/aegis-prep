# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability (Private Disclosure Only)

**Please do NOT report security vulnerabilities via public GitHub Issues, Pull Requests, or Discussions.**

Instead, report vulnerabilities confidentially using **GitHub Private Vulnerability Reporting**:

1. Navigate to the repository's **Security** tab on GitHub (`https://github.com/aegis-prep/aegis-prep/security`).
2. Click **Advisories** → **Report a vulnerability** (direct link: `https://github.com/aegis-prep/aegis-prep/security/advisories/new`).
3. Include a minimal anonymized reproduction (never include real production credentials or confidential customer repositories).

## In-Scope Security Issues

We treat the following classes of issues as high-priority security defects under Aegis-Prep's core invariants:

1. **Secret Redaction Bypass**: Any credential, API key, token, private key, JWT, or embedded password that leaks unredacted into `scan_facts.json` or `evidence_room_report.html`.
2. **False `PATTERN_FOUND` Bypass (Jidoka Failure)**: A crafted file or non-production path (`tests/`, `examples/`, `docs/`) that causes Aegis-Prep to emit `PATTERN_FOUND` without valid production evidence or despite contradicting `risk` findings.
3. **Local-Only Boundary Violation**: Any code path that opens a network connection or transmits raw files, code snippets, or telemetry. Aegis-Prep has no network code; any such path is a defect.
4. **Standalone HTML XSS or External Resource Leakage**: Any injection vector in `evidence_room_report.html` or unintended external network/CDN reference.

## Response & Remediation Process

- **Acknowledgment**: Best effort, typically within 7 days of a private report (single maintainer).
- **Triage & Regression Test**: We reproduce locally, add a failing TDD security regression test, and verify the fix passes the full Jidoka Quality Gate before disclosure.
- **Coordinated Disclosure**: Once patched and released, we publish a GitHub Security Advisory crediting the reporter (unless anonymity is requested).
