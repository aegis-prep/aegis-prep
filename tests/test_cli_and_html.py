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
    assert "zero_code_retention" not in data["tool"]
    assert data["tool"]["source_snippets_embedded"] is True
    assert data["tool"]["include_snippets"] is True
    assert data["questionnaire_summary"]["offline_mode"] is True
    assert data["schema_version"] == "2.0.0"
    assert data["questionnaire_summary"]["total_questions"] == 19
    assert data["questionnaire_summary"]["pattern_found_count"] == 11
    assert data["questionnaire_summary"]["andon_stop_count"] == 8

    # 3. Standalone HTML Report assertions (zero CDN, facts-only default view, required UI elements)
    assert not re.search(r'<script[^>]+src=["\']https?://', html_text, re.I)
    assert not re.search(r'<link[^>]+href=["\']https?://', html_text, re.I)
    assert "LOCAL-ONLY / MASKED SNIPPETS EMBEDDED" in html_text
    assert "badge-snippets-embedded" in html_text
    assert "Facts &amp; Hashes Only" in html_text
    assert "Redacted Code Snippet" in html_text
    assert 'class="mode-facts-only"' in html_text
    assert "PATTERN FOUND IN CODE" in html_text
    assert "ACTION REQUIRED (ANDON STOP)" in html_text
    assert "Export CSV" in html_text
    assert (
        "Structured with Aegis-Prep — Open-Source Offline Security Questionnaire Triage CLI"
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
    assert ("CODE " + "VER" + "IFIED") not in html_text
    assert ("SHA-256 " + "Verified Evidence Citations") not in html_text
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
        schema_version="2.0.0",
        tool={"name": "aegis-prep", "version": "0.1.0", "mode": "deterministic_static_analysis", "source_snippets_embedded": False},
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
        schema_version="2.0.0",
        tool={"name": "aegis-prep", "version": "0.1.0", "mode": "deterministic_static_analysis", "source_snippets_embedded": False},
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


def test_r2_a3_no_overstated_verification_wording_or_legacy_status(tmp_path: Path) -> None:
    """A-3 & D10: Output uses PATTERN_FOUND, pattern_found_count, schema 2.0.0, and avoids overstated verification wording."""
    out_dir = tmp_path / "out"
    rc = main(["scan", "--repo", str(FIXTURE_REPO), "--questions", str(FIXTURE_CSV), "--out", str(out_dir)])
    assert rc == 0

    facts_text = (out_dir / "scan_facts.json").read_text(encoding="utf-8")
    html_text = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")
    data = json.loads(facts_text)

    assert data["schema_version"] == "2.0.0"
    assert "pattern_found_count" in data["questionnaire_summary"]
    assert "verified_count" not in data["questionnaire_summary"]
    statuses = {r["status"] for r in data["questionnaire_summary"]["results"]}
    assert statuses <= {"PATTERN_FOUND", "ANDON_STOP"}
    assert "PATTERN_FOUND" in statuses

    for forbidden in (
        "Verified " + "at",
        "Confirmed" + " ",
        "Enforced " + "via",
        "verification " + "engine",
        "verification " + "dossier",
        "zero hardcoded credentials detected",
    ):
        assert forbidden not in facts_text, f"Overstated phrase {forbidden!r} found in scan_facts.json"
        assert forbidden not in html_text, f"Overstated phrase {forbidden!r} found in HTML"

    assert "Pattern at " in facts_text
    assert "Static pattern report with SHA-256 file references" in html_text
    assert "Open-Source Offline Security Questionnaire Triage CLI" in html_text
    assert 'data-status-filter="PATTERN_FOUND"' in html_text


def test_r2_a6_snippet_badge_json_flag_and_cited_only_file_hashes(tmp_path: Path) -> None:
    """A-6, D11 & D12: Dynamic snippet badge, source_snippets_embedded bool, and cited-only file_hashes by default."""
    repo = tmp_path / "mini_repo"
    repo.mkdir()
    (repo / "Dockerfile").write_text("FROM python:3.12-slim\nUSER appuser\n", encoding="utf-8")
    (repo / ".env").write_text("APP_ENV=production\n", encoding="utf-8")
    (repo / "customers").mkdir()
    (repo / "customers" / "acme_migration.sql").write_text("SELECT 1;\n", encoding="utf-8")

    # 1. Default run (snippet-free, cited-only file_hashes)
    out_def = tmp_path / "out_default"
    assert main(["scan", "--repo", str(repo), "--out", str(out_def)]) == 0
    html_def = (out_def / "evidence_room_report.html").read_text(encoding="utf-8")
    data_def = json.loads((out_def / "scan_facts.json").read_text(encoding="utf-8"))

    assert "LOCAL-ONLY / NO SOURCE SNIPPETS" in html_def
    assert ("ZERO CODE " + "RETENTION") not in html_def.upper()
    assert "zero_code_retention" not in data_def["tool"]
    assert data_def["tool"]["source_snippets_embedded"] is False
    assert data_def["repository"]["files_scanned"] == 3
    assert set(data_def["file_hashes"].keys()) == {"Dockerfile"}
    assert ".env" not in data_def["file_hashes"]
    assert "customers/acme_migration.sql" not in data_def["file_hashes"]

    # 2. --include-snippets + --full-manifest
    out_snip = tmp_path / "out_snippets"
    assert main(["scan", "--repo", str(repo), "--out", str(out_snip), "--include-snippets", "--full-manifest"]) == 0
    html_snip = (out_snip / "evidence_room_report.html").read_text(encoding="utf-8")
    data_snip = json.loads((out_snip / "scan_facts.json").read_text(encoding="utf-8"))

    assert "LOCAL-ONLY / MASKED SNIPPETS EMBEDDED" in html_snip
    assert "badge-snippets-embedded" in html_snip
    assert "LOCAL-ONLY / NO SOURCE SNIPPETS" not in html_snip
    assert data_snip["tool"]["source_snippets_embedded"] is True
    assert set(data_snip["file_hashes"].keys()) == {"Dockerfile", ".env", "customers/acme_migration.sql"}
    # manifest_sha256 is identical whether --full-manifest is set or not
    assert data_snip["repository"]["manifest_sha256"] == data_def["repository"]["manifest_sha256"]


def test_r3_b4_output_dir_inside_repo_excluded_from_manifest(tmp_path: Path) -> None:
    """B-4: Repeated scans writing --out <repo>/reports must produce identical manifest_sha256 and files_scanned."""
    repo = tmp_path / "repo_with_reports"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    out_dir = repo / "reports"

    assert main(["scan", "--repo", str(repo), "--out", str(out_dir)]) == 0
    d1 = json.loads((out_dir / "scan_facts.json").read_text(encoding="utf-8"))

    assert main(["scan", "--repo", str(repo), "--out", str(out_dir)]) == 0
    d2 = json.loads((out_dir / "scan_facts.json").read_text(encoding="utf-8"))

    assert d1["repository"]["files_scanned"] == 1
    assert d2["repository"]["files_scanned"] == 1
    assert d1["repository"]["manifest_sha256"] == d2["repository"]["manifest_sha256"]


def test_r3_r1_out_dir_only_excludes_tool_output_files_not_source_dir(tmp_path: Path) -> None:
    """R-1: --out pointing to an existing source subdir or repo root excludes only tool output files, never source files."""
    # Case 1: --out <repo>/sub where sub/keep.py already exists
    repo_sub = tmp_path / "repo_sub"
    (repo_sub / "sub").mkdir(parents=True)
    (repo_sub / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo_sub / "sub" / "keep.py").write_text("y = 2\n", encoding="utf-8")
    out_sub = repo_sub / "sub"

    assert main(["scan", "--repo", str(repo_sub), "--out", str(out_sub)]) == 0
    s1 = json.loads((out_sub / "scan_facts.json").read_text(encoding="utf-8"))
    assert main(["scan", "--repo", str(repo_sub), "--out", str(out_sub)]) == 0
    s2 = json.loads((out_sub / "scan_facts.json").read_text(encoding="utf-8"))

    assert s1["repository"]["files_scanned"] == 2
    assert s2["repository"]["files_scanned"] == 2
    assert s1["repository"]["manifest_sha256"] == s2["repository"]["manifest_sha256"]

    # Case 2: --out <repo> (directly at repository root)
    repo_root = tmp_path / "repo_root"
    repo_root.mkdir()
    (repo_root / "app.py").write_text("z = 3\n", encoding="utf-8")

    assert main(["scan", "--repo", str(repo_root), "--out", str(repo_root)]) == 0
    r1 = json.loads((repo_root / "scan_facts.json").read_text(encoding="utf-8"))
    assert main(["scan", "--repo", str(repo_root), "--out", str(repo_root)]) == 0
    r2 = json.loads((repo_root / "scan_facts.json").read_text(encoding="utf-8"))

    assert r1["repository"]["files_scanned"] == 1
    assert r2["repository"]["files_scanned"] == 1
    assert r1["repository"]["manifest_sha256"] == r2["repository"]["manifest_sha256"]


def test_r3_b7_csp_hardening_and_pattern_css_classes(tmp_path: Path) -> None:
    """B-7: Both generated reports and docs/index.html enforce base-uri/form-action 'none' and use status-pattern/progress-pattern."""
    out_dir = tmp_path / "csp_out"
    assert main(["scan", "--repo", str(FIXTURE_REPO), "--questions", str(FIXTURE_CSV), "--out", str(out_dir)]) == 0
    report_html = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")
    portal_html = (Path(__file__).resolve().parent.parent / "docs" / "index.html").read_text(encoding="utf-8")

    for doc_name, content in (("report", report_html), ("portal", portal_html)):
        assert "Content-Security-Policy" in content, f"Missing CSP in {doc_name}"
        assert "base-uri 'none'" in content, f"Missing base-uri 'none' in {doc_name}"
        assert "form-action 'none'" in content, f"Missing form-action 'none' in {doc_name}"

    assert "status-pattern" in report_html
    assert "progress-pattern" in report_html
    assert ("status-" + "verified") not in report_html
    assert ("progress-" + "verified") not in report_html


def test_r3_v1_cli_version_is_0_1_1() -> None:
    """V-1: CLI --version reports aegis-prep 0.1.1."""
    import subprocess
    import sys

    proc = subprocess.run(
        [sys.executable, "-m", "aegis_prep", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.stdout.strip() == "aegis-prep 0.1.1"


def test_r3_p1_packaging_manifest_check_dist_and_publish_workflow(tmp_path: Path) -> None:
    """P-1: Verify setuptools>=77.0.3, MANIFEST.in pruning, scripts/check_dist.py validation, publish.yml hardening, and README links."""
    import importlib.util
    import io
    import re
    import tarfile
    import tomllib
    import zipfile

    repo_root = Path(__file__).resolve().parent.parent

    # 1. pyproject.toml build-system & project metadata
    pyproject = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["build-system"]["requires"] == ["setuptools>=77.0.3"]
    assert pyproject["project"]["name"] == "aegis-prep"
    version = pyproject["project"]["version"]
    assert version == "0.1.1"

    # 2. MANIFEST.in prunes non-package directories
    manifest_text = (repo_root / "MANIFEST.in").read_text(encoding="utf-8")
    for pruned in ("tests", "fixtures", "docs", ".github", "_local_ops"):
        assert f"prune {pruned}" in manifest_text

    # 3. publish.yml workflow invariants (trigger, env, full 40-hex SHAs, tag check via env, check_dist)
    publish_text = (repo_root / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
    assert "types: [published]" in publish_text
    assert "name: pypi" in publish_text
    assert "id-token: write" in publish_text
    assert "RELEASE_TAG: ${{ github.event.release.tag_name }}" in publish_text
    assert "scripts/check_dist.py" in publish_text
    assert "uv run --with build python -m build" in publish_text
    uses_refs = re.findall(r"uses:\s+([^\s#]+)", publish_text)
    assert len(uses_refs) == 5
    for ref in uses_refs:
        assert re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$", ref), f"Unpinned action in publish.yml: {ref}"

    # 4. README.md has PyPI notice and zero relative Markdown links
    readme_text = (repo_root / "README.md").read_text(encoding="utf-8")
    assert "The only official PyPI project is `aegis-prep` (https://pypi.org/project/aegis-prep/)." in readme_text
    assert "not published on PyPI" not in readme_text
    for link_target in re.findall(r"\]\(([^)]+)\)", readme_text):
        assert link_target.startswith(("https://", "http://", "#")), f"Relative link in README.md: {link_target}"

    # 5. scripts/check_dist.py unit validation (valid vs forbidden sdist/wheel)
    spec = importlib.util.spec_from_file_location("check_dist", repo_root / "scripts" / "check_dist.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    def _make_archives(dest: Path, sdist_files: list[str], wheel_files: list[str], ver: str = version) -> None:
        dest.mkdir(parents=True, exist_ok=True)
        with tarfile.open(dest / f"aegis_prep-{ver}.tar.gz", "w:gz") as tf:
            for rel in sdist_files:
                payload = b"x\n"
                ti = tarfile.TarInfo(name=f"aegis_prep-{ver}/{rel}")
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
        with zipfile.ZipFile(dest / f"aegis_prep-{ver}-py3-none-any.whl", "w") as zf:
            for rel in wheel_files:
                zf.writestr(rel, "x\n")

    good_dir = tmp_path / "good_dist"
    _make_archives(
        good_dir,
        ["pyproject.toml", "README.md", "LICENSE", "aegis_prep/__init__.py"],
        ["aegis_prep/__init__.py", f"aegis_prep-{version}.dist-info/METADATA"],
    )
    assert mod.verify_distributions(good_dir, repo_root / "pyproject.toml") == []

    bad_sdist_dir = tmp_path / "bad_sdist"
    _make_archives(
        bad_sdist_dir,
        ["pyproject.toml", "README.md", "LICENSE", "aegis_prep/__init__.py", "tests/test_x.py"],
        ["aegis_prep/__init__.py", f"aegis_prep-{version}.dist-info/METADATA"],
    )
    bad_sdist_errs = mod.verify_distributions(bad_sdist_dir, repo_root / "pyproject.toml")
    assert any("tests" in e for e in bad_sdist_errs)

    bad_wheel_dir = tmp_path / "bad_wheel"
    _make_archives(
        bad_wheel_dir,
        ["pyproject.toml", "README.md", "LICENSE", "aegis_prep/__init__.py"],
        ["aegis_prep/__init__.py", f"aegis_prep-{version}.dist-info/METADATA", "fixtures/secret.py"],
    )
    bad_wheel_errs = mod.verify_distributions(bad_wheel_dir, repo_root / "pyproject.toml")
    assert any("fixtures/secret.py" in e for e in bad_wheel_errs)

    bad_ver_dir = tmp_path / "bad_ver"
    _make_archives(
        bad_ver_dir,
        ["pyproject.toml", "README.md", "LICENSE", "aegis_prep/__init__.py"],
        ["aegis_prep/__init__.py", "aegis_prep-0.9.9.dist-info/METADATA"],
        ver="0.9.9",
    )
    bad_ver_errs = mod.verify_distributions(bad_ver_dir, repo_root / "pyproject.toml")
    assert len(bad_ver_errs) >= 2





