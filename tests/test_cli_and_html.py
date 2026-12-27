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
    assert data["schema_version"] == "2.1.0"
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
    assert 'data-copy-text="[DRAFT - static pattern match only; review before sending] Third-party AI, cloud' in html_text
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
    (clean_repo / "utf16_corrupt.txt").write_bytes(b"\xff\xfe\x00")
    rc_andon = main(["scan", "--repo", str(clean_repo), "--out", str(tmp_path / "o3"), "--fail-on", "andon"])
    assert rc_andon == 1
    facts = json.loads((tmp_path / "o3" / "scan_facts.json").read_text(encoding="utf-8"))
    # R5-49: Valid UTF-16 BOM files are decoded & scanned; undecodable UTF-16 is skipped and marked unreadable
    assert facts["repository"]["files_scanned"] == 2
    assert facts["stats"]["skipped_utf16_files_count"] == 1
    assert "utf16_corrupt.txt" in facts["stats"]["unreadable_files"]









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

    assert data["schema_version"] == "2.1.0"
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


def test_r3_v1_cli_version_is_0_1_2() -> None:
    """V-1 / v0.1.2: CLI --version reports aegis-prep 0.1.2."""
    import subprocess
    import sys

    proc = subprocess.run(
        [sys.executable, "-m", "aegis_prep", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.stdout.strip() == "aegis-prep 0.1.2"


def test_r3_p1_packaging_manifest_check_dist_and_publish_workflow(tmp_path: Path) -> None:
    """P-1 / A-11 / A-13: Verify setuptools>=77.0.3, Apache-2.0 LICENSE hash, MANIFEST.in, check_dist.py, publish.yml hardening, and README links."""
    import hashlib
    import importlib.util
    import io
    import re
    import sys
    import tarfile
    import tomllib
    import zipfile

    repo_root = Path(__file__).resolve().parent.parent

    # 0. A-11: Verbatim Apache-2.0 LICENSE text (normalize CRLF on Windows autocrlf checkouts)
    raw_license = (repo_root / "LICENSE").read_bytes()
    if sys.platform == "win32":
        raw_license = raw_license.replace(b"\r\n", b"\n")
    license_sha = hashlib.sha256(raw_license).hexdigest()
    assert license_sha == "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"

    # 1. pyproject.toml build-system & project metadata
    pyproject = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["build-system"]["requires"] == ["setuptools>=77.0.3"]
    assert pyproject["project"]["name"] == "aegis-prep"
    version = pyproject["project"]["version"]
    assert version == "0.1.2"

    # 2. MANIFEST.in prunes non-package directories and includes KNOWN_LIMITATIONS.md
    manifest_text = (repo_root / "MANIFEST.in").read_text(encoding="utf-8")
    assert "include KNOWN_LIMITATIONS.md" in manifest_text
    for pruned in ("tests", "fixtures", "docs", ".github", "_local_ops"):
        assert f"prune {pruned}" in manifest_text

    # 3. publish.yml workflow invariants (trigger, env, full 40-hex SHAs, ancestor check, tests, pinned build/twine, tag check via env, check_dist)
    publish_text = (repo_root / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
    assert "types: [published]" in publish_text
    assert "name: pypi" in publish_text
    assert "id-token: write" in publish_text
    assert "fetch-depth: 0" in publish_text
    assert "enable-cache: false" in publish_text
    assert 'git merge-base --is-ancestor "$GITHUB_SHA" origin/main' in publish_text
    assert "uv sync --locked" in publish_text
    assert "uv run pytest -v" in publish_text
    assert "RELEASE_TAG: ${{ github.event.release.tag_name }}" in publish_text
    assert "scripts/check_dist.py" in publish_text
    assert "uv run --with build==1.6.1 python -m build" in publish_text
    assert "uv run --with twine==7.0.0 twine check dist/*" in publish_text
    uses_refs = re.findall(r"uses:\s+([^\s#]+)", publish_text)
    assert len(uses_refs) == 5
    for ref in uses_refs:
        assert re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$", ref), f"Unpinned action in publish.yml: {ref}"

    # 4. README.md has PyPI notice, KNOWN_LIMITATIONS link, and zero relative Markdown links
    readme_text = (repo_root / "README.md").read_text(encoding="utf-8")
    assert "The only official PyPI project is `aegis-prep` (https://pypi.org/project/aegis-prep/)." in readme_text
    assert "https://github.com/aegis-prep/aegis-prep/blob/main/KNOWN_LIMITATIONS.md" in readme_text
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
        ["pyproject.toml", "README.md", "KNOWN_LIMITATIONS.md", "LICENSE", "aegis_prep/__init__.py"],
        ["aegis_prep/__init__.py", f"aegis_prep-{version}.dist-info/METADATA"],
    )
    assert mod.verify_distributions(good_dir, repo_root / "pyproject.toml") == []

    bad_sdist_dir = tmp_path / "bad_sdist"
    _make_archives(
        bad_sdist_dir,
        ["pyproject.toml", "README.md", "KNOWN_LIMITATIONS.md", "LICENSE", "aegis_prep/__init__.py", "tests/test_x.py"],
        ["aegis_prep/__init__.py", f"aegis_prep-{version}.dist-info/METADATA"],
    )
    bad_sdist_errs = mod.verify_distributions(bad_sdist_dir, repo_root / "pyproject.toml")
    assert any("tests" in e for e in bad_sdist_errs)

    bad_wheel_dir = tmp_path / "bad_wheel"
    _make_archives(
        bad_wheel_dir,
        ["pyproject.toml", "README.md", "KNOWN_LIMITATIONS.md", "LICENSE", "aegis_prep/__init__.py"],
        ["aegis_prep/__init__.py", f"aegis_prep-{version}.dist-info/METADATA", "fixtures/secret.py"],
    )
    bad_wheel_errs = mod.verify_distributions(bad_wheel_dir, repo_root / "pyproject.toml")
    assert any("fixtures/secret.py" in e for e in bad_wheel_errs)

    bad_ver_dir = tmp_path / "bad_ver"
    _make_archives(
        bad_ver_dir,
        ["pyproject.toml", "README.md", "KNOWN_LIMITATIONS.md", "LICENSE", "aegis_prep/__init__.py"],
        ["aegis_prep/__init__.py", "aegis_prep-0.9.9.dist-info/METADATA"],
        ver="0.9.9",
    )
    bad_ver_errs = mod.verify_distributions(bad_ver_dir, repo_root / "pyproject.toml")
    assert len(bad_ver_errs) >= 2


def test_r4_a5_non_utf8_filename_and_lone_surrogate_do_not_crash(tmp_path: Path) -> None:
    """A-5: Non-UTF-8 filename (Linux) and lone surrogate in JSON tool name must exit 0 with valid UTF-8 outputs."""
    import os
    import sys

    repo = tmp_path / "surrogate_repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "mcp.json").write_text('{"tools": [{"name": "\\ud800tool", "inputSchema": {"type": "object"}}]}\n', encoding="utf-8")

    if sys.platform != "win32":
        raw_path = os.path.join(os.fsencode(repo), b"r\xe9sum\xe9.txt")
        with open(raw_path, "wb") as fh:
            fh.write(b"hello\n")

    out_dir = tmp_path / "out_a5"
    rc = main(["scan", "--repo", str(repo), "--out", str(out_dir)])
    assert rc == 0
    # Both outputs MUST be valid UTF-8
    (out_dir / "scan_facts.json").read_bytes().decode("utf-8")
    (out_dir / "evidence_room_report.html").read_bytes().decode("utf-8")

    # Normal fixture manifest_sha256 MUST stay identical to v0.1.1 (normalize CRLF on Windows checkouts)
    from aegis_prep.extractor import scan_repository

    if sys.platform == "win32":
        import shutil

        lf_fixture = tmp_path / "lf_sample_ai_saas"
        shutil.copytree(FIXTURE_REPO, lf_fixture)
        for fp in lf_fixture.rglob("*"):
            if fp.is_file():
                fp.write_bytes(fp.read_bytes().replace(b"\r\n", b"\n"))
        fix_scan = scan_repository(lf_fixture)
    else:
        fix_scan = scan_repository(FIXTURE_REPO)
    assert fix_scan.repository["manifest_sha256"] == "c6bb7488990ed0f8e182a5d48f19b83694db038318144b0beee29c4b35bdbfff"


def test_r4_a6_symlink_output_rejected_and_atomic_write(tmp_path: Path) -> None:
    """A-6: Output file symlink and in-repo symlink --out exit 3 without overwriting victim; failures preserve prior output."""
    import os
    import sys

    if sys.platform == "win32":
        return

    victim = tmp_path / "victim.txt"
    victim.write_text("DO_NOT_OVERWRITE", encoding="utf-8")

    repo = tmp_path / "repo_a6"
    (repo / "dist").mkdir(parents=True)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    os.symlink(victim, repo / "dist" / "scan_facts.json")

    rc = main(["scan", "--repo", str(repo), "--out", str(repo / "dist")])
    assert rc == 3
    assert victim.read_text(encoding="utf-8") == "DO_NOT_OVERWRITE"

    # Symlink --out inside repo also rejected with exit 3
    ext_dir = tmp_path / "ext_target"
    ext_dir.mkdir()
    os.symlink(ext_dir, repo / "linked_out")
    rc2 = main(["scan", "--repo", str(repo), "--out", str(repo / "linked_out")])
    assert rc2 == 3
    assert not (ext_dir / "scan_facts.json").exists()


def test_r4_a7_truncated_lines_unreadable_excluded_dirs_and_schema_2_1(tmp_path: Path) -> None:
    """A-7: Lines >20k chars halt AP-04 with truncated count; excluded dirs reported; schema_version is 2.1.0."""
    repo = tmp_path / "repo_a7"
    (repo / "build").mkdir(parents=True)
    (repo / "build" / "deploy.py").write_text("x = 1\n", encoding="utf-8")
    padding = " " * 20_100
    (repo / "bundle.min.js").write_text(
        f'const k = process.env.API_KEY;{padding}const leaked = "AKIAIOSFODNN7EXAMPLE";\n',
        encoding="utf-8",
    )

    out_dir = tmp_path / "out_a7"
    assert main(["scan", "--repo", str(repo), "--out", str(out_dir)]) == 0
    data = json.loads((out_dir / "scan_facts.json").read_text(encoding="utf-8"))
    html_text = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")

    assert data["schema_version"] == "2.1.0"
    assert data["stats"]["truncated_lines_count"] >= 1
    assert data["stats"]["excluded_dirs_count"] >= 1
    assert "build" in data["stats"]["excluded_dir_names"]
    by_id = {r["id"]: r for r in data["questionnaire_summary"]["results"]}
    assert by_id["AP-04"]["status"] == "ANDON_STOP"
    assert "Truncated lines" in html_text
    assert "Excluded dirs" in html_text


def test_r4_a8_linear_runtime_on_adversarial_js_and_dockerfile() -> None:
    """A-8: 20,000-line `import {` JS file and 20,000-blank-line Dockerfile each finish well under 5 seconds."""
    import time
    from aegis_prep.extractor import _FactCollector, _analyze_dockerfile, _analyze_js_ts_file
    from aegis_prep.redactor import redact_snippet_line

    js_lines = ["import {"] * 20_000
    js_content = "\n".join(js_lines)
    t0 = time.monotonic()
    _analyze_js_ts_file("a.js", js_content, js_lines, "0" * 64, _FactCollector())
    assert time.monotonic() - t0 < 5.0

    df_lines = ["FROM python:3.12.4-slim"] + [""] * 20_000 + ["USER app"]
    t1 = time.monotonic()
    _analyze_dockerfile("Dockerfile", df_lines, "0" * 64, _FactCollector())
    assert time.monotonic() - t1 < 5.0

    t2 = time.monotonic()
    redact_snippet_line("token = x" + " " * 19_900)
    assert time.monotonic() - t2 < 2.0


def test_r4_a9_graceful_handling_of_deep_json_large_int_and_huge_csv(tmp_path: Path, capsys) -> None:
    """A-9: Deeply nested JSON, >4300-digit JSON int, and >131072-char CSV field never leak Python tracebacks."""
    repo = tmp_path / "repo_a9"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "deep.json").write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    (repo / "bigint.json").write_text('{"n": ' + "9" * 5000 + "}\n", encoding="utf-8")

    out_dir = tmp_path / "out_a9"
    rc = main(["scan", "--repo", str(repo), "--out", str(out_dir)])
    assert rc == 0
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err

    huge_csv = tmp_path / "huge.csv"
    huge_csv.write_text("ID,Category,Question\nAP-01,AI," + "A" * 140_000 + "\n", encoding="utf-8")
    rc_csv = main(["scan", "--repo", str(repo), "--questions", str(huge_csv), "--out", str(tmp_path / "out_csv")])
    assert rc_csv == 3
    err_csv = capsys.readouterr().err
    assert "[Aegis-Prep] Error:" in err_csv
    assert "Traceback" not in err_csv


def test_r4_a12_ap03_pyproject_keywords_js_catalog_and_unclassified_count(tmp_path: Path) -> None:
    """A-12: pyproject keywords must not match AP-03; 10 JS packages yield 10 vendors; unclassified count reported."""
    from aegis_prep.extractor import scan_repository
    from aegis_prep.matcher import load_questions, match_questionnaire

    # 1. pyproject.toml with keywords=["openai", "anthropic"] and dependencies=[] -> AP-03 ANDON_STOP
    d_kw = tmp_path / "kw_only"
    d_kw.mkdir()
    (d_kw / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\nkeywords = ["openai", "anthropic"]\ndependencies = []\n',
        encoding="utf-8",
    )
    by_kw = {q.id: q for q in match_questionnaire(load_questions(None), scan_repository(d_kw), offline=True)}
    assert by_kw["AP-03"].status == "ANDON_STOP"

    # 2. package.json with 10 known JS SDK packages -> 10 vendors + unclassified count reported
    d_js = tmp_path / "js_10"
    d_js.mkdir()
    (d_js / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {
                    "@pinecone-database/pinecone": "^2.0.0",
                    "@sendgrid/mail": "^8.0.0",
                    "posthog-node": "^4.0.0",
                    "groq-sdk": "^0.5.0",
                    "cohere-ai": "^7.0.0",
                    "@mistralai/mistralai": "^1.0.0",
                    "dd-trace": "^5.0.0",
                    "@google/generative-ai": "^0.21.0",
                    "@langchain/openai": "^0.3.0",
                    "stripe": "^16.0.0",
                    "left-pad-custom-pkg": "^1.0.0",
                }
            }
        ),
        encoding="utf-8",
    )
    scan_js = scan_repository(d_js)
    vendors = {s.vendor for s in scan_js.subprocessors}
    assert len(vendors) == 10
    assert scan_js.stats["unclassified_manifest_packages_count"] == 1
    by_js = {q.id: q for q in match_questionnaire(load_questions(None), scan_js, offline=True)}
    assert by_js["AP-03"].status == "PATTERN_FOUND"
    assert "not classified" in by_js["AP-03"].answer_draft


def test_r4b_2_env_fallback_is_warning_not_risk_and_neutral_ap04_copy(tmp_path: Path) -> None:
    """R4-2: Env literal fallback halts AP-04 with neutral copy (no 'rotate') and exits 0 under --fail-on risk; new placeholders ignored; real literal secret still exits 2."""
    # 1. Non-empty literal fallback ("custom") -> AP-04 ANDON_STOP, --fail-on risk exits 0, no "rotate"
    repo_fb = tmp_path / "repo_fb"
    repo_fb.mkdir()
    (repo_fb / "app.py").write_text(
        'import os\nKEY = os.getenv("OPENAI_API_KEY", "custom")\n',
        encoding="utf-8",
    )
    out_fb = tmp_path / "out_fb"
    rc_fb = main(["scan", "--repo", str(repo_fb), "--out", str(out_fb), "--fail-on", "risk"])
    assert rc_fb == 0
    data_fb = json.loads((out_fb / "scan_facts.json").read_text(encoding="utf-8"))
    fb_facts = [f for f in data_fb["facts"] if "env_secret_literal_fallback" in f["control_tags"]]
    assert len(fb_facts) == 1
    assert fb_facts[0]["signal"] == "warning"
    ap04_fb = [r for r in data_fb["questionnaire_summary"]["results"] if r["id"] == "AP-04"][0]
    assert ap04_fb["status"] == "ANDON_STOP"
    combined_fb = (
        (ap04_fb["answer_draft"] or "")
        + " "
        + (ap04_fb["andon_reason"] or "")
        + " "
        + " ".join(ap04_fb["human_action_checklist"])
    ).lower()
    assert "rotate" not in combined_fb
    assert "purge" not in combined_fb

    # 2. R6-16: Placeholder-like non-empty literal defaults ALSO halt AP-04 neutrally (warning, not hardcoded secret risk)
    for ph in ("none", "NULL", "xxx", "Test", "empty", "not-needed", "NO-KEY"):
        repo_ph = tmp_path / f"repo_ph_{ph}"
        repo_ph.mkdir()
        (repo_ph / "app.py").write_text(
            f'import os\nKEY = os.getenv("OPENAI_API_KEY", "{ph}")\n',
            encoding="utf-8",
        )
        out_ph = tmp_path / f"out_ph_{ph}"
        rc_ph = main(["scan", "--repo", str(repo_ph), "--out", str(out_ph), "--fail-on", "risk"])
        assert rc_ph == 0
        data_ph = json.loads((out_ph / "scan_facts.json").read_text(encoding="utf-8"))
        ap04_ph = [r for r in data_ph["questionnaire_summary"]["results"] if r["id"] == "AP-04"][0]
        assert ap04_ph["status"] == "ANDON_STOP", f"Non-empty literal default {ph!r} must halt AP-04 under R6-16"
        assert "rotate" not in (ap04_ph["andon_reason"] or "").lower()

    # 3. Real literal secret -> still signal="risk", --fail-on risk exits 2, checklist includes rotate
    repo_lit = tmp_path / "repo_lit"
    repo_lit.mkdir()
    (repo_lit / "app.py").write_text(
        'api_key = "Sup3rS3cretSyntheticLitVal987654"\n',
        encoding="utf-8",
    )
    out_lit = tmp_path / "out_lit"
    rc_lit = main(["scan", "--repo", str(repo_lit), "--out", str(out_lit), "--fail-on", "risk"])
    assert rc_lit == 2
    data_lit = json.loads((out_lit / "scan_facts.json").read_text(encoding="utf-8"))
    ap04_lit = [r for r in data_lit["questionnaire_summary"]["results"] if r["id"] == "AP-04"][0]
    assert ap04_lit["status"] == "ANDON_STOP"
    assert any("rotate" in item.lower() for item in ap04_lit["human_action_checklist"])


def test_r4b_5_deep_attribute_chain_python_no_traceback(tmp_path: Path, capsys) -> None:
    """R4-5: Deeply chained attribute access in Python catches RecursionError across entire file analysis."""
    repo = tmp_path / "repo_deep_attr"
    repo.mkdir()
    (repo / "app.py").write_text("x = a" + ".b" * 1100 + "\n", encoding="utf-8")
    out_dir = tmp_path / "out_deep_attr"
    rc = main(["scan", "--repo", str(repo), "--out", str(out_dir)])
    assert rc == 0
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err
    assert "RecursionError" not in captured.err
    data = json.loads((out_dir / "scan_facts.json").read_text(encoding="utf-8"))
    assert data["stats"]["parse_failed_files_count"] == 1


def test_r5_2_honest_hardcoded_secret_tile_and_value_masked_wording(tmp_path: Path, capsys) -> None:
    """R5-2: OAuth2PasswordBearer(tokenUrl=...) must show 0 Hardcoded-credential pattern matches and never say 'secret(s) redacted' or 'secret redaction(s)'."""
    repo = tmp_path / "r5_2_oauth"
    repo.mkdir()
    (repo / "auth.py").write_text(
        'from fastapi.security import OAuth2PasswordBearer\n'
        'oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/token")\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_r5_2"
    rc = main(["scan", "--repo", str(repo), "--out", str(out_dir)])
    assert rc == 0
    stdout = capsys.readouterr().out
    assert "secret redaction(s)" not in stdout
    assert "value(s) masked in snippet windows" in stdout
    html = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")
    assert "Hardcoded-credential pattern matches" in html
    assert "Secret Tokens Auto-Redacted" not in html
    assert "secret(s) redacted" not in html
    # KPI value for hardcoded credentials must be 0 even when snippet masking masked tokenUrl
    assert '<div class="kpi-num">0</div>\n            <div class="kpi-lbl">Hardcoded-credential pattern matches</div>' in html


def test_r5_6_json_disclaimer_review_required_checklist_and_draft_csv(tmp_path: Path) -> None:
    """R5-6: JSON includes top-level disclaimer, per-item review_required=True, 1-item checklist on PATTERN_FOUND; Copy & CSV carry draft prefix and new filename."""
    out_dir = tmp_path / "out_r5_6"
    rc = main(["scan", "--repo", str(FIXTURE_REPO), "--questions", str(FIXTURE_CSV), "--out", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "scan_facts.json").read_text(encoding="utf-8"))
    assert "disclaimer" in data and "not an audit" in data["disclaimer"].lower()
    results = data["questionnaire_summary"]["results"]
    assert all(r.get("review_required") is True for r in results)
    pf_items = [r for r in results if r["status"] == "PATTERN_FOUND"]
    assert len(pf_items) >= 1
    assert all(len(r["human_action_checklist"]) >= 1 for r in pf_items)

    html = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")
    assert "aegis_prep_draft_triage.csv" in html
    assert "aegis_prep_questionnaire_responses.csv" not in html
    assert "[DRAFT - static pattern match only; review before sending] " in html


def test_r5_7_no_tautological_n_of_n_or_provisioned_in_iac_drafts(tmp_path: Path) -> None:
    """R5-7: IaC drafts say 'Declared in Terraform' instead of 'Provisioned' and avoid tautological 'N of N' when denominator is not independent."""
    from aegis_prep.extractor import scan_repository
    from aegis_prep.matcher import load_questions, match_questionnaire

    scan = scan_repository(FIXTURE_REPO)
    by = {q.id: q for q in match_questionnaire(load_questions(FIXTURE_CSV), scan, offline=True)}
    for qid in ("AP-11", "AP-12", "AP-13", "AP-14", "AP-17", "AP-18", "AP-25"):
        draft = by[qid].answer_draft
        assert "Provisioned" not in draft, f"{qid} still says 'Provisioned': {draft}"
        assert " of 1 " not in draft and " of 2 " not in draft, f"{qid} still has tautological 'N of N': {draft}"


def test_r5_11_usage_errors_exit_with_code_3(capsys) -> None:
    """R5-11: Argparse usage errors (--fail-on bogus, missing --repo, unknown subcommand) must exit 3 (matching --help), not 2."""
    import pytest

    for bad_argv in (
        ["scan", "--repo", ".", "--fail-on", "bogus"],
        ["scan"],
        ["unknown-cmd"],
    ):
        with pytest.raises(SystemExit) as exc_info:
            main(bad_argv)
        assert exc_info.value.code == 3, f"Expected exit code 3 for {bad_argv}, got {exc_info.value.code}"
        _ = capsys.readouterr()


def test_r5_42_to_r5_53_leaks_robustness_performance_and_cli(tmp_path: Path, capsys) -> None:
    """Round 5 Wave C (R5-42..R5-53): MemoryError guard, perf < 5s, leak/boundary/PGP/UTF-16/hash-withholding/path-redaction/CLI."""
    import os
    import subprocess
    import time

    # R5-42: 6 KB parser stack overflow does not crash with traceback
    r42 = tmp_path / "r42"
    r42.mkdir()
    (r42 / "gen.py").write_text("x = " + "-" * 5967 + "1\n", encoding="utf-8")
    (r42 / "ok.py").write_text("import os\nk = os.environ['OPENAI_API_KEY']\n", encoding="utf-8")
    rc42 = main(["scan", "--repo", str(r42), "--out", str(tmp_path / "out42")])
    err42 = capsys.readouterr().err
    assert rc42 == 0 and "Traceback" not in err42

    # R5-43: All 3 pathological inputs complete well under 5 seconds
    r43a = tmp_path / "r43a"
    r43a.mkdir()
    (r43a / "a.ts").write_text(("a" * 19990 + "\n") * 20, encoding="utf-8")
    t0 = time.monotonic()
    assert main(["scan", "--repo", str(r43a), "--out", str(tmp_path / "out43a")]) == 0
    assert time.monotonic() - t0 < 5.0

    r43b = tmp_path / "r43b"
    r43b.mkdir()
    one_line = json.dumps({"tools": [{"name": f"t_{i}", "inputSchema": {"type": "object"}} for i in range(1000)]})
    (r43b / "tools.json").write_text(one_line, encoding="utf-8")
    t0 = time.monotonic()
    assert main(["scan", "--repo", str(r43b), "--out", str(tmp_path / "out43b")]) == 0
    assert time.monotonic() - t0 < 5.0

    r43c = tmp_path / "r43c"
    r43c.mkdir()
    deps_json = json.dumps({"name": "x", "dependencies": {f"@acme/pkg-{i}": "^1.0.0" for i in range(12000)}}, indent=2)
    (r43c / "package.json").write_text(deps_json, encoding="utf-8")
    t0 = time.monotonic()
    assert main(["scan", "--repo", str(r43c), "--out", str(tmp_path / "out43c")]) == 0
    assert time.monotonic() - t0 < 5.0

    # R5-44, R5-45, R5-46: Loopback DSN, special chars ?/#, compose list, Docker ENV space, CJK/\n boundary, PGP block, Example prefix
    r_leak = tmp_path / "r_leak"
    r_leak.mkdir()
    pw_loop = "LoopbackPass98765432"
    pw_q = "SpecQMark?Pass987654"
    compose_sec = "ComposeSecretValue98765432109876543210"
    docker_tok = "DockerSpaceEnvTokenValue9876543210"
    ant_key = "sk-ant-api03-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    pgp_body = "MIIPGPBodyLineSyntheticValue0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    ex_pw = "ExamplePrefixSecretValue98765432"
    (r_leak / "docker-compose.yml").write_text(f"services:\n  web:\n    environment:\n      - SECRET_KEY_BASE={compose_sec}\n", encoding="utf-8")
    (r_leak / "Dockerfile").write_text(f"FROM python:3.12.4-slim\nENV API_TOKEN {docker_tok}\nUSER app\n", encoding="utf-8")
    (r_leak / "app.py").write_text(
        f'import os\n'
        f'DB1 = "postgresql://app:{pw_loop}@127.0.0.1:5432/prod"\n'
        f'DB2 = "postgresql://app:{pw_q}@db.internal:5432/prod"\n'
        f'# \u65e5\u672c\u8a9e\u30ad\u30fc{ant_key}\u3067\u3059\n'
        f'PASSWORD = "{ex_pw}"\n'
        f'PGP = """-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n{pgp_body}\n-----END PGP PRIVATE KEY BLOCK-----"""\n'
        f'K = os.environ["OPENAI_API_KEY"]\n',
        encoding="utf-8",
    )
    out_leak = tmp_path / "out_leak"
    assert main(["scan", "--repo", str(r_leak), "--out", str(out_leak), "--include-snippets"]) == 0
    raw_json = (out_leak / "scan_facts.json").read_text(encoding="utf-8")
    raw_html = (out_leak / "evidence_room_report.html").read_text(encoding="utf-8")
    for secret in (pw_loop, pw_q, compose_sec, docker_tok, ant_key, pgp_body, ex_pw):
        assert secret not in raw_json, f"Secret leaked in JSON: {secret[:12]}"
        assert secret not in raw_html, f"Secret leaked in HTML: {secret[:12]}"

    # R5-49, R5-50, R5-51: UTF-16 .env scanned, file_sha256 withheld, snippet_sha256 null in default, token in path redacted
    r_meta = tmp_path / "r_meta"
    r_meta.mkdir()
    gh_tok = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    ak_val = "AKIA" + "Q7ZP4MX2LK9TR5WE"
    (r_meta / ".env").write_bytes(f"AWS_ACCESS_KEY_ID={ak_val}\r\n".encode("utf-16"))
    (r_meta / f"{gh_tok}.py").write_text("def broken(:\n", encoding="utf-8")
    out_meta = tmp_path / "out_meta"
    assert main(["scan", "--repo", str(r_meta), "--out", str(out_meta), "--full-manifest"]) == 0
    meta_json_text = (out_meta / "scan_facts.json").read_text(encoding="utf-8")
    meta_html_text = (out_meta / "evidence_room_report.html").read_text(encoding="utf-8")
    meta_data = json.loads(meta_json_text)
    assert gh_tok not in meta_json_text and gh_tok not in meta_html_text
    assert meta_data["file_hashes"][".env"] == "withheld (secret-bearing file)"
    assert all(f["snippet_sha256"] is None for f in meta_data["facts"])
    ap04 = next(q for q in meta_data["questionnaire_summary"]["results"] if q["id"] == "AP-04")
    assert ap04["status"] == "ANDON_STOP"

    # R5-48: --trust-git works on a git worktree (where .git is a file) and isolates untracked files
    wt_main = tmp_path / "wt_main"
    wt_dir = tmp_path / "wt_checkout"
    wt_main.mkdir()
    (wt_main / "app.py").write_text('import os\nk = os.environ["OPENAI_API_KEY"]\n', encoding="utf-8")
    git_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    subprocess.run(["git", "-C", str(wt_main), "init", "-b", "main"], check=True, capture_output=True, env=git_env)
    subprocess.run(["git", "-C", str(wt_main), "add", "."], check=True, capture_output=True, env=git_env)
    subprocess.run(["git", "-C", str(wt_main), "commit", "-m", "init"], check=True, capture_output=True, env=git_env)
    subprocess.run(["git", "-C", str(wt_main), "worktree", "add", "-b", "wt-br", str(wt_dir)], check=True, capture_output=True, env=git_env)
    (wt_dir / "untracked.py").write_text('import boto3\nc = boto3.client("bedrock-runtime")\n', encoding="utf-8")
    out_wt = tmp_path / "out_wt"
    assert main(["scan", "--repo", str(wt_dir), "--out", str(out_wt), "--trust-git"]) == 0
    wt_data = json.loads((out_wt / "scan_facts.json").read_text(encoding="utf-8"))
    assert wt_data["repository"]["git_branch"] == "wt-br"
    assert wt_data["stats"]["untracked_files_count"] == 1
    assert next(q for q in wt_data["questionnaire_summary"]["results"] if q["id"] == "AP-02")["status"] == "ANDON_STOP"

    # R5-48 & R5-53: --trust-git on non-git exits 3; --repo "" exits 3; --repo <file> exits 3; header-only CSV exits 3; intermediate symlink --out exits 3
    non_git = tmp_path / "non_git"
    non_git.mkdir()
    (non_git / "a.py").write_text("x = 1\n", encoding="utf-8")
    assert main(["scan", "--repo", str(non_git), "--out", str(tmp_path / "o_tg"), "--trust-git"]) == 3
    assert main(["scan", "--repo", "", "--out", str(tmp_path / "o_empty")]) == 3
    rc_file = main(["scan", "--repo", str(non_git / "a.py"), "--out", str(tmp_path / "o_file")])
    err_file = capsys.readouterr().err
    assert rc_file == 3 and "not a directory" in err_file.lower()
    hdr_csv = tmp_path / "header_only.csv"
    hdr_csv.write_text("id,category,question\n", encoding="utf-8")
    assert main(["scan", "--repo", str(non_git), "--questions", str(hdr_csv), "--out", str(tmp_path / "o_csv")]) == 3
    if hasattr(os, "symlink"):
        outside = tmp_path / "outside_dir"
        outside.mkdir()
        link_in_repo = non_git / "linkdir"
        try:
            os.symlink(outside, link_in_repo)
        except OSError:
            pass
        else:
            assert main(["scan", "--repo", str(non_git), "--out", str(link_in_repo / "sub")]) == 3

    # R5-47: Unreadable directory halts AP-04 (non-root POSIX only)
    if os.name == "posix" and os.getuid() != 0:
        r_perm = tmp_path / "r_perm"
        (r_perm / "secret_dir").mkdir(parents=True)
        (r_perm / "app.py").write_text("import os\nk = os.environ['OPENAI_API_KEY']\n", encoding="utf-8")
        (r_perm / "secret_dir" / "a.env").write_text("AWS_ACCESS_KEY_ID=" + ak_val + "\n", encoding="utf-8")
        os.chmod(r_perm / "secret_dir", 0o000)
        try:
            out_perm = tmp_path / "out_perm"
            assert main(["scan", "--repo", str(r_perm), "--out", str(out_perm)]) == 0
            pdata = json.loads((out_perm / "scan_facts.json").read_text(encoding="utf-8"))
            assert pdata["stats"]["unreadable_files_count"] >= 1
            ap04_p = next(q for q in pdata["questionnaire_summary"]["results"] if q["id"] == "AP-04")
            assert ap04_p["status"] == "ANDON_STOP"
        finally:
            os.chmod(r_perm / "secret_dir", 0o755)


def test_f2_help_output_succeeds_under_ascii_io_encoding() -> None:
    """F2: Top-level and scan --help must exit 0 under strict ASCII stdout encoding (e.g. Windows cp932)."""
    import os
    import subprocess
    import sys

    env = {**os.environ, "PYTHONIOENCODING": "ascii"}
    for args in ([sys.executable, "-m", "aegis_prep", "--help"], [sys.executable, "-m", "aegis_prep", "scan", "--help"]):
        proc = subprocess.run(args, capture_output=True, text=True, env=env, check=False)
        assert proc.returncode == 0, f"cmd={args!r} stderr={proc.stderr!r}"
        assert proc.stdout.strip() != ""









