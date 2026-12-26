"""End-to-end CLI and standalone HTML report verification tests."""

from __future__ import annotations

import json
import re
from pathlib import Path

from aegis_prep.cli import main

FIXTURE_REPO = Path(__file__).resolve().parent.parent / "fixtures" / "sample_ai_saas"
FIXTURE_CSV = Path(__file__).resolve().parent.parent / "fixtures" / "buyer_questionnaire.csv"


def test_cli_offline_end_to_end_and_html_integrity(tmp_path: Path) -> None:
    out_dir = tmp_path / "dist"
    exit_code = main(
        [
            "scan",
            "--repo",
            str(FIXTURE_REPO),
            "--questions",
            str(FIXTURE_CSV),
            "--out",
            str(out_dir),
            "--offline",
        ]
    )
    assert exit_code == 0

    facts_file = out_dir / "scan_facts.json"
    html_file = out_dir / "evidence_room_report.html"
    assert facts_file.exists()
    assert html_file.exists()

    facts_text = facts_file.read_text(encoding="utf-8")
    html_text = html_file.read_text(encoding="utf-8")

    # 1. Zero secret leakage in BOTH output artifacts
    forbidden_secret = "sk-proj-syntheticTestFixtureSecretValue9876543210abcdef"
    assert forbidden_secret not in facts_text
    assert forbidden_secret not in html_text
    assert "****REDACTED****" in facts_text
    assert "****REDACTED****" in html_text

    # 2. Valid JSON schema & summary
    data = json.loads(facts_text)
    assert data["tool"]["zero_code_retention"] is True
    assert data["questionnaire_summary"]["offline_mode"] is True
    assert data["questionnaire_summary"]["total_questions"] == 19
    assert data["questionnaire_summary"]["verified_count"] == 14
    assert data["questionnaire_summary"]["andon_stop_count"] == 5

    # 3. Standalone HTML Report assertions (zero CDN, NDA-Safe default, required UI elements)
    assert not re.search(r'<script[^>]+src=["\']https?://', html_text, re.I)
    assert not re.search(r'<link[^>]+href=["\']https?://', html_text, re.I)
    assert "LOCAL-FIRST / ZERO CODE RETENTION" in html_text
    assert "AST Fact &amp; Hash Only (NDA-Safe)" in html_text
    assert "Redacted Code Snippet" in html_text
    assert 'class="mode-nda-safe"' in html_text
    assert "CODE VERIFIED" in html_text
    assert "ACTION REQUIRED (ANDON STOP)" in html_text
    assert "Export CSV" in html_text
    assert (
        "Structured with Aegis-Prep — Open-Source Zero-Retention Security Questionnaire Engine"
        in html_text
    )
    assert "<svg" in html_text

    # 4. Strict initial disclosure & ALL filter alignment (NDA-Safe + All active)
    assert '<body class="mode-nda-safe">' in html_text
    assert 'id="btn-nda" class="seg-btn active" data-mode="nda" aria-pressed="true"' in html_text
    assert 'id="btn-snippet" class="seg-btn" data-mode="snippet" aria-pressed="false"' in html_text
    assert 'class="filter-btn active" data-status-filter="ALL" aria-pressed="true"' in html_text
    assert 'setDisclosureMode("nda");' in html_text
    assert "applyFilters();" in html_text

    # 5. Scroll-bounded snippet pre blocks
    assert "max-height: 220px;" in html_text
    assert "overflow-y: auto;" in html_text

    # 6. Refined metadata (no raw "(N/A)" or "UNTRACKED_NO_GIT" constants in HTML)
    assert "(N/A)" not in html_text
    assert "UNTRACKED_NO_GIT" not in html_text

    # 7. Print / PDF audit-ready styles (@media print)
    assert "@media print" in html_text
    assert "break-inside: avoid;" in html_text
    assert ".q-card.hidden" in html_text
    assert ".controls-bar" in html_text

    # 8. Part A Craftsmanship polish assertions
    # 8a. Inline backticks rendered as <code class="inline-code"> while data-copy-text stays plain
    assert '<code class="inline-code">' in html_text
    assert 'data-copy-text="' in html_text
    assert 'data-copy-text="Upstream LLM data storage' in html_text
    # 8b. Specular highlight & subtle technical grid, modernized cards without legacy 4px left border
    assert "inset 0 1px 0 rgba(255, 255, 255, 0.06)" in html_text
    assert "border-left: 4px solid" not in html_text
    # 8c. Tabular figures
    assert "font-variant-numeric: tabular-nums;" in html_text
    # 8d. Keyboard shortcut '/' search & Escape clear
    assert '<kbd class="kbd-hint"' in html_text
    assert 'e.key === "/"' in html_text
    assert 'e.key === "Escape"' in html_text
    # 8e. Rotating accordion chevron & per-citation snippet toggle
    assert "chevron-icon" in html_text
    assert "data-snippet-toggle" in html_text
    assert "View snippet" in html_text
    # 8f. Accessibility :focus-visible & beforeprint/afterprint details expansion
    assert ":focus-visible" in html_text
    assert 'addEventListener("beforeprint"' in html_text
    assert 'addEventListener("afterprint"' in html_text
    # 8g. Inline SVG data-URI favicon (zero external CDN)
    assert 'rel="icon" type="image/svg+xml" href="data:image/svg+xml,' in html_text
    # 8h. Clipboard fallback for file:// contexts & honest SHA-256 integrity wording
    assert "execCommand" in html_text
    assert "Cryptographic Code Proof" not in html_text
    assert "Cryptographic Evidence Citations" not in html_text
    assert "SHA-256 Verified Evidence Citations" in html_text


def test_cli_strip_snippets_physically_omits_code_from_html_dom(tmp_path: Path) -> None:
    out_dir = tmp_path / "dist_stripped"
    exit_code = main(
        [
            "scan",
            "--repo",
            str(FIXTURE_REPO),
            "--questions",
            str(FIXTURE_CSV),
            "--out",
            str(out_dir),
            "--offline",
            "--strip-snippets",
        ]
    )
    assert exit_code == 0
    html_text = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")

    # Zero snippet boxes, code blocks, or proprietary source code lines anywhere in the HTML DOM
    assert 'data-snippet-box' not in html_text
    assert 'class="mini-btn snippet-toggle-btn"' not in html_text
    assert "<pre><code>" not in html_text
    assert "def build_openai_client" not in html_text
    assert "HTTPSRedirectMiddleware" in html_text  # AST metadata/summary still present
    assert "Snippets Physically Stripped" in html_text


def test_inline_code_rendering_prevents_xss() -> None:
    from aegis_prep.html_builder import _render_inline_code

    rendered = _render_inline_code('Check `<script>alert(1)</script>` and `app/main.py:10` & <b>tag</b>')
    assert "<script>" not in rendered
    assert "<b>" not in rendered
    assert '<code class="inline-code">&lt;script&gt;alert(1)&lt;/script&gt;</code>' in rendered
    assert '<code class="inline-code">app/main.py:10</code>' in rendered
    assert "&amp; &lt;b&gt;tag&lt;/b&gt;" in rendered


def test_html_metadata_renders_branch_when_present_and_hides_na(tmp_path: Path) -> None:
    from aegis_prep.html_builder import build_html_report
    from aegis_prep.models import ScanResult

    scan_with_git = ScanResult(
        schema_version="1.0.0",
        tool={"name": "aegis-prep", "version": "0.1.0", "mode": "deterministic_static_analysis", "zero_code_retention": True},
        scanned_at="2026-12-26T00:00:00Z",
        repository={
            "name": "acme-ai",
            "git_commit": "abcdef1234567890abcdef1234567890abcdef12",
            "git_branch": "main",
            "files_scanned": 3,
            "manifest_sha256": "0" * 64,
        },
        file_hashes={},
        subprocessors=[],
        facts=[],
        stats={"total_facts": 0, "facts_by_domain": {}, "subprocessors_count": 0, "total_redactions_applied": 0},
    )
    html_git = build_html_report(scan_with_git, [])
    assert "acme-ai (main)" in html_git
    assert "abcdef123456" in html_git
    assert "Local Snapshot (No Git VCS)" not in html_git

    scan_no_git = ScanResult(
        schema_version="1.0.0",
        tool={"name": "aegis-prep", "version": "0.1.0", "mode": "deterministic_static_analysis", "zero_code_retention": True},
        scanned_at="2026-12-26T00:00:00Z",
        repository={
            "name": "acme-local",
            "git_commit": "UNTRACKED_NO_GIT",
            "git_branch": "N/A",
            "files_scanned": 2,
            "manifest_sha256": "1" * 64,
        },
        file_hashes={},
        subprocessors=[],
        facts=[],
        stats={"total_facts": 0, "facts_by_domain": {}, "subprocessors_count": 0, "total_redactions_applied": 0},
    )
    html_local = build_html_report(scan_no_git, [])
    assert ">acme-local<" in html_local
    assert "(N/A)" not in html_local
    assert "UNTRACKED_NO_GIT" not in html_local
    assert "Local Snapshot (No Git VCS)" in html_local
