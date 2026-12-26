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
            "--include-snippets",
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
    assert data["tool"]["include_snippets"] is True
    assert data["questionnaire_summary"]["offline_mode"] is True
    assert data["questionnaire_summary"]["total_questions"] == 19
    assert data["questionnaire_summary"]["verified_count"] == 12
    assert data["questionnaire_summary"]["andon_stop_count"] == 7

    # 3. Standalone HTML Report assertions (zero CDN, facts-only default view, required UI elements)
    assert not re.search(r'<script[^>]+src=["\']https?://', html_text, re.I)
    assert not re.search(r'<link[^>]+href=["\']https?://', html_text, re.I)
    assert "LOCAL-FIRST / ZERO CODE RETENTION" in html_text
    assert "Facts &amp; Hashes Only" in html_text
    assert "Redacted Code Snippet" in html_text
    assert 'class="mode-facts-only"' in html_text
    assert "PATTERN FOUND IN CODE" in html_text
    assert "ACTION REQUIRED (ANDON STOP)" in html_text
    assert "Export CSV" in html_text
    assert (
        "Structured with Aegis-Prep — Open-Source Zero-Retention Security Questionnaire Engine"
        in html_text
    )
    assert "<svg" in html_text

    # 4. Strict initial disclosure & ALL filter alignment
    assert '<body class="mode-facts-only">' in html_text
    assert 'id="btn-facts-only" class="seg-btn active" data-mode="facts" aria-pressed="true"' in html_text
    assert 'id="btn-snippet" class="seg-btn" data-mode="snippet" aria-pressed="false"' in html_text
    assert 'class="filter-btn active" data-status-filter="ALL" aria-pressed="true"' in html_text
    assert 'setDisclosureMode("facts");' in html_text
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
    assert 'data-copy-text="Third-party AI, cloud' in html_text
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
    assert "Evidence Citations (SHA-256 file reference)" in html_text


def test_cli_strip_snippets_deprecated_flag_warns_and_omits_code(tmp_path: Path, capsys) -> None:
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
    captured = capsys.readouterr()
    assert "--strip-snippets is deprecated" in captured.err
    html_text = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")

    # Zero snippet boxes, code blocks, or proprietary source code lines anywhere in the HTML DOM
    assert 'data-snippet-box' not in html_text
    assert 'class="mini-btn snippet-toggle-btn"' not in html_text
    assert "<pre><code>" not in html_text
    assert "def build_openai_client" not in html_text
    assert "HTTPSRedirectMiddleware" in html_text  # AST metadata/summary still present
    assert "No Source Snippets Embedded" in html_text


def test_s3_default_output_omits_snippets_from_both_html_and_json(tmp_path: Path) -> None:
    """S3 / D2: Default CLI output MUST contain zero source code snippets in HTML and zero redacted_snippet keys in JSON."""
    out_dir = tmp_path / "dist_default"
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

    facts_text = (out_dir / "scan_facts.json").read_text(encoding="utf-8")
    html_text = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")
    data = json.loads(facts_text)

    # JSON MUST NOT contain any redacted_snippet key anywhere
    assert '"redacted_snippet"' not in facts_text
    for fact in data["facts"]:
        assert "redacted_snippet" not in fact
    for item in data["questionnaire_summary"]["results"]:
        for cit in item["citations"]:
            assert "redacted_snippet" not in cit

    # HTML MUST NOT contain snippet-box DOM elements or fixture source lines
    assert 'data-snippet-box' not in html_text
    assert "<pre><code>" not in html_text
    assert "def build_openai_client" not in html_text
    assert "def build_openai_client" not in facts_text
    assert "summarize_with_openai" not in html_text
    assert "summarize_with_openai" not in facts_text


def test_s6_no_network_imports_in_package() -> None:
    """S6 / D1 acceptance test: aegis_prep/ MUST contain zero network module imports (urllib, socket, http.client)."""
    import ast

    pkg_root = Path(__file__).resolve().parent.parent / "aegis_prep"
    forbidden_roots = {"urllib", "socket"}
    forbidden_full = {"http.client", "http"}

    violations: list[str] = []
    for py_file in sorted(pkg_root.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in forbidden_roots or alias.name in forbidden_full or top in forbidden_full:
                        violations.append(f"{py_file.name}:{node.lineno}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                if top in forbidden_roots or node.module in forbidden_full or top in forbidden_full:
                    violations.append(f"{py_file.name}:{node.lineno}: from {node.module} import ...")

    assert violations == [], f"Forbidden network imports found in aegis_prep/: {violations}"


def test_s9_scope_limitations_and_d4_labels(tmp_path: Path) -> None:
    """S9 / D4 acceptance test: HTML report MUST include Scope & Limitations and updated D4 labels."""
    out_dir = tmp_path / "dist_s9"
    exit_code = main(
        [
            "scan",
            "--repo",
            str(FIXTURE_REPO),
            "--questions",
            str(FIXTURE_CSV),
            "--out",
            str(out_dir),
        ]
    )
    assert exit_code == 0
    html_text = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")

    # Scope & Limitations banner present
    assert "Scope &amp; Limitations" in html_text
    assert "not an audit" in html_text.lower()
    assert "human review" in html_text.lower() or "review before sending" in html_text.lower()
    assert "parse failed" in html_text.lower()
    assert "non-production" in html_text.lower()

    # D4 new labels present
    assert "PATTERN FOUND IN CODE" in html_text
    assert "Evidence Citations (SHA-256 file reference)" in html_text
    assert "Draft Response (review before sending)" in html_text
    assert "Scan Summary" in html_text

    # Old overstated labels & NDA-Safe completely absent
    assert "CODE VERIFIED" not in html_text
    assert "SHA-256 Verified Evidence Citations" not in html_text
    assert "Proposed CISO / Buyer Response" not in html_text
    assert "Audit Telemetry &amp; Assurance Metrics" not in html_text
    assert "nda-safe" not in html_text.lower()


def test_p2_3_self_scan_produces_zero_false_positive_secrets_in_package() -> None:
    """P2-3: Scanning Aegis-Prep's own package source MUST NOT false-positive on its own regex/scanner code."""
    from aegis_prep.extractor import scan_repository

    pkg_dir = Path(__file__).resolve().parent.parent / "aegis_prep"
    scan = scan_repository(pkg_dir)
    pkg_secret_fps = [
        (f.file_path, f.line_start, f.summary)
        for f in scan.facts
        if "hardcoded_secret_detected" in f.control_tags
    ]
    assert pkg_secret_fps == [], f"Self-scan false positives in aegis_prep/: {pkg_secret_fps}"


def test_p2_4_demo_disclaimer_rendered_at_top_of_report(tmp_path: Path) -> None:
    """P2-4: Optional --demo-disclaimer renders escaped banner at top of HTML report."""
    out_dir = tmp_path / "dist_demo"
    banner = "Unaffiliated with the scanned project. Heuristic static scan of commit deadbeef1234. Not a security assessment."
    exit_code = main(
        [
            "scan",
            "--repo",
            str(FIXTURE_REPO),
            "--out",
            str(out_dir),
            "--demo-disclaimer",
            banner,
        ]
    )
    assert exit_code == 0
    html_text = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")
    assert banner in html_text
    assert html_text.index('class="demo-disclaimer"') < html_text.index('<header class="hero">')


def test_a10_html_csp_csv_formula_neutralization_contrast_and_aria(tmp_path: Path) -> None:
    """A10: Report HTML includes default-src 'none' CSP, CSV formula neutralization + UTF-8 BOM, better muted contrast, and search aria-label."""
    out_dir = tmp_path / "dist_a10"
    main(["scan", "--repo", str(FIXTURE_REPO), "--out", str(out_dir)])
    html_text = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")

    assert "Content-Security-Policy" in html_text
    assert "default-src 'none'" in html_text
    assert 'aria-label="Search questions, controls, file paths, or fact IDs"' in html_text
    assert "--text-muted: #94a3b8;" in html_text or "--text-muted: #8fa3be;" in html_text
    assert "\\uFEFF" in html_text
    assert "/^[=+\\-@\\t\\r]/" in html_text


def test_a11_ui_uses_detected_third_party_sdks_instead_of_subprocessor(tmp_path: Path) -> None:
    """A11: Report UI uses 'Detected third-party SDKs' rather than legal term 'Subprocessor'."""
    out_dir = tmp_path / "dist_a11"
    main(["scan", "--repo", str(FIXTURE_REPO), "--out", str(out_dir)])
    html_text = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")

    assert "Detected third-party SDKs" in html_text
    assert "Subprocessor SDKs" not in html_text
    assert "Discovered Third-Party Subprocessors" not in html_text


def test_a6_cli_exit_codes_fail_on_input_errors_and_utf16_skip(tmp_path: Path, capsys) -> None:
    """A6: --fail-on exit codes (0/1/2), formatted input error (3), and UTF-16 file skip tracking."""
    # 1. Non-existent repo -> formatted stderr error + exit code 3 (no uncaught traceback)
    rc_missing = main(["scan", "--repo", str(tmp_path / "does_not_exist"), "--out", str(tmp_path / "o1")])
    assert rc_missing == 3
    err = capsys.readouterr().err
    assert "[Aegis-Prep] Error:" in err

    # 2. --fail-on risk -> exit 2 on fixture (contains hardcoded secret risk); --fail-on andon -> exit 2 on risk, 1 on ANDON without risk
    rc_risk = main(
        [
            "scan",
            "--repo",
            str(FIXTURE_REPO),
            "--questions",
            str(FIXTURE_CSV),
            "--out",
            str(tmp_path / "o2"),
            "--fail-on",
            "risk",
        ]
    )
    assert rc_risk == 2

    clean_repo = tmp_path / "clean_repo"
    clean_repo.mkdir()
    (clean_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    (clean_repo / "utf16_note.txt").write_bytes("hello utf16\n".encode("utf-16"))
    rc_andon = main(["scan", "--repo", str(clean_repo), "--out", str(tmp_path / "o3"), "--fail-on", "andon"])
    assert rc_andon == 1
    facts = json.loads((tmp_path / "o3" / "scan_facts.json").read_text(encoding="utf-8"))
    assert facts["stats"]["skipped_utf16_files_count"] == 1
    assert "utf16_note.txt" not in facts["file_hashes"]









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
