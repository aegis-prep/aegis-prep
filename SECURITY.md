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

1. **Secret Redaction Bypass**: Any recognized secret leaking into default snippet-free outputs (`scan_facts.json` metadata/summaries or `evidence_room_report.html`), or a PEM private key body / documented pattern leaking under `--include-snippets`. (Note: Aegis-Prep uses a limited pattern set and is not a general-purpose secret scanner; see [`KNOWN_LIMITATIONS.md`](https://github.com/aegis-prep/aegis-prep/blob/main/KNOWN_LIMITATIONS.md).)
2. **False `PATTERN_FOUND` Bypass (Jidoka Failure)**: Within the static detection scope documented in [`README.md`](https://github.com/aegis-prep/aegis-prep/blob/main/README.md) and [`KNOWN_LIMITATIONS.md`](https://github.com/aegis-prep/aegis-prep/blob/main/KNOWN_LIMITATIONS.md), an input or non-production path that causes a rule to emit `PATTERN_FOUND` contrary to its documented logic. Bypasses already listed in `KNOWN_LIMITATIONS.md` should be filed as normal public GitHub Issues rather than security advisories.
3. **Local-Only Boundary Violation**: Any code path that opens a network connection or transmits raw files, code snippets, or telemetry. Aegis-Prep has no network code; any such path is a defect.
4. **Standalone HTML XSS or External Resource Leakage**: Any injection vector in `evidence_room_report.html` or unintended external network/CDN reference.

## Output Privacy & Hash Preimage Caution

- SHA-256 hashes of small files containing low-entropy values can be probed via offline dictionary or brute-force attacks if shared with untrusted parties.
- By default, Aegis-Prep omits `snippet_sha256` (`null`) unless `--include-snippets` is passed, and withholds `file_sha256` (`withheld (secret-bearing file)`) for secret-bearing filenames (`.env*` (except `*.example`), `*.pem`, `*.key`, `.netrc`, `.npmrc`, `.pypirc`, `*vault_pass*`, `id_rsa*`, `credentials*`) and any file where a hardcoded-credential pattern matched (including under `--full-manifest`). Review `scan_facts.json` and HTML reports before sharing externally.

## Response & Remediation Process

- **Acknowledgment**: Best effort, typically within 7 days of a private report (single maintainer).
- **Triage & Regression Test**: We reproduce locally, add a failing TDD security regression test, and verify the fix passes the full Jidoka Quality Gate before disclosure.
- **Coordinated Disclosure**: Once patched and released, we publish a GitHub Security Advisory crediting the reporter (unless anonymity is requested).
