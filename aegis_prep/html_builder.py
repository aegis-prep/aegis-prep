"""Standalone Fortune-500 CISO Evidence Room HTML Report builder (zero external CDN)."""

from __future__ import annotations

import html
import json
import math
import re
from typing import Any

from aegis_prep.models import EvaluatedQuestion, ScanResult

_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")

# Inline brand shield SVG favicon (100% standalone data URI, zero external requests)
_FAVICON_DATA_URI = (
    "data:image/svg+xml,"
    "%3Csvg%20xmlns%3D%27http%3A//www.w3.org/2000/svg%27%20viewBox%3D%270%200%2032%2032%27%3E"
    "%3Cdefs%3E%3ClinearGradient%20id%3D%27g%27%20x1%3D%270%27%20y1%3D%270%27%20x2%3D%271%27%20y2%3D%271%27%3E"
    "%3Cstop%20offset%3D%270%25%27%20stop-color%3D%27%2310b981%27/%3E"
    "%3Cstop%20offset%3D%27100%25%27%20stop-color%3D%27%230ea5e9%27/%3E"
    "%3C/linearGradient%3E%3C/defs%3E"
    "%3Crect%20width%3D%2732%27%20height%3D%2732%27%20rx%3D%278%27%20fill%3D%27%23070c18%27/%3E"
    "%3Cpath%20d%3D%27M16%2026s8-4%208-10V8.5L16%205%208%208.5V16c0%206%208%2010%208%2010z%27%20fill%3D%27url(%23g)%27/%3E"
    "%3Cpath%20d%3D%27M12.5%2016l2.3%202.3%204.7-4.8%27%20fill%3D%27none%27%20stroke%3D%27%23070c18%27%20stroke-width%3D%272.4%27%20stroke-linecap%3D%27round%27%20stroke-linejoin%3D%27round%27/%3E"
    "%3C/svg%3E"
)


def _safe_json_for_script(obj: Any) -> str:
    """Serialize JSON safely for inline <script> embedding."""
    raw = json.dumps(obj, ensure_ascii=False)
    return raw.replace("</", "<\\/").replace("<!--", "<\\!--")


def _render_inline_code(text: str) -> str:
    """Escape HTML first (strict XSS safety), then wrap inline `backtick` spans in <code class="inline-code">."""
    escaped = html.escape(text)
    return _INLINE_CODE_RE.sub(r'<code class="inline-code">\1</code>', escaped)


def _highlight_redacted(snippet: str) -> str:
    """Escape HTML in code snippet and highlight ****REDACTED**** tokens."""
    escaped = html.escape(snippet)
    return escaped.replace(
        "****REDACTED****",
        '<span class="redacted-token">****REDACTED****</span>',
    )


def build_html_report(
    scan: ScanResult,
    evaluated: list[EvaluatedQuestion],
    *,
    include_snippets: bool = False,
    demo_disclaimer: str | None = None,
) -> str:
    """Render a completely standalone, CDN-free dark-navy CISO Evidence Room HTML report."""
    total_q = len(evaluated)
    pattern_found_count = sum(1 for q in evaluated if q.status == "PATTERN_FOUND")
    andon_count = total_q - pattern_found_count
    verified_pct = round((pattern_found_count / total_q) * 100, 1) if total_q else 0.0
    andon_pct = round(100.0 - verified_pct, 1) if total_q else 0.0

    # SVG Donut Chart geometry (radius 54, circumference ~339.292)
    radius = 54.0
    circumference = 2.0 * math.pi * radius
    verified_arc = circumference * (pattern_found_count / total_q) if total_q else 0.0
    andon_arc = circumference - verified_arc

    repo_name = html.escape(str(scan.repository.get("name", "unknown")))
    raw_commit = str(scan.repository.get("git_commit", "")).strip()
    raw_dirty = scan.repository.get("git_dirty")
    git_trusted = bool(scan.repository.get("git_trusted", False))
    is_no_git = not raw_commit or raw_commit.upper() in ("UNTRACKED_NO_GIT", "N/A", "NONE")
    if raw_commit.upper() == "SUBDIRECTORY_SNAPSHOT":
        git_commit_title = "Subdirectory snapshot inside a parent Git repository (no standalone commit)"
        git_commit_display = "subdirectory snapshot (no commit)"
    elif raw_commit.upper() == "GITDIR_POINTER_NOT_FOLLOWED":
        git_commit_title = "Git worktree or submodule .git file pointer (not followed for safety)"
        git_commit_display = "Git worktree/submodule pointer (commit not resolved)"
    elif is_no_git:
        git_commit_title = "Local Snapshot (No Git VCS)"
        git_commit_display = "Local Snapshot (No Git VCS)"
    else:
        short_sha = raw_commit[:12] if len(raw_commit) >= 12 else raw_commit
        dirty_suffix = " (dirty)" if raw_dirty is True else (" (clean)" if raw_dirty is False else "")
        git_commit_title = html.escape(f"{raw_commit}{dirty_suffix}")
        git_commit_display = html.escape(f"{short_sha}{dirty_suffix}")

    raw_branch = str(scan.repository.get("git_branch", "")).strip()
    if not raw_branch or raw_branch.upper() in ("N/A", "NONE", "UNKNOWN"):
        repo_display = repo_name
    else:
        repo_display = f"{repo_name} ({html.escape(raw_branch)})"

    manifest_sha = html.escape(str(scan.repository.get("manifest_sha256", "")))
    files_scanned = int(scan.repository.get("files_scanned", 0))
    scanned_at = html.escape(scan.scanned_at)
    redactions_total = int(scan.stats.get("total_redactions_applied", 0))
    hardcoded_secrets_count = int(scan.stats.get("hardcoded_secrets_detected", 0))
    distinct_sdk_count = len({s.package.lower() for s in scan.subprocessors})
    total_facts = int(scan.stats.get("total_facts", 0))
    non_prod_count = int(scan.stats.get("non_production_files_skipped", 0))
    skipped_large_count = int(scan.stats.get("skipped_large_files_count", 0))
    skipped_binary_count = int(scan.stats.get("binary_files_skipped_count", 0))
    skipped_utf16_count = int(scan.stats.get("skipped_utf16_files_count", 0))
    parse_failed_count = int(scan.stats.get("parse_failed_files_count", 0))
    truncated_lines_count = int(scan.stats.get("truncated_lines_count", 0))
    unreadable_files_count = int(scan.stats.get("unreadable_files_count", 0))
    excluded_dirs_count = int(scan.stats.get("excluded_dirs_count", 0))
    mode_badge = "OFFLINE (GIT INVOKED LOCALLY)" if git_trusted else "OFFLINE DETERMINISTIC"

    categories = sorted({q.category for q in evaluated})
    category_options = "\n".join(
        f'<option value="{html.escape(c)}">{html.escape(c)}</option>' for c in categories
    )

    # Build Subprocessors Table rows
    if scan.subprocessors:
        sub_rows = []
        for s in scan.subprocessors:
            sub_rows.append(
                "<tr>"
                f"<td><strong>{html.escape(s.vendor)}</strong></td>"
                f"<td><span class=\"cat-chip\">{html.escape(s.category)}</span></td>"
                f"<td><code>{html.escape(s.package)}</code></td>"
                f"<td>{html.escape(s.role)}</td>"
                f"<td class=\"mono\">{html.escape(s.file_path)}:{s.line_number}</td>"
                "</tr>"
            )
        subprocessor_html = f"""
        <div class="table-wrap">
          <table class="sub-table">
            <thead>
              <tr>
                <th>Vendor</th>
                <th>Category</th>
                <th>SDK / Package</th>
                <th>Processing Role</th>
                <th>Manifest Citation</th>
              </tr>
            </thead>
            <tbody>
              {"".join(sub_rows)}
            </tbody>
          </table>
        </div>
        """
    else:
        subprocessor_html = '<p class="muted-note">No recognized third-party SDKs were detected in dependency manifests.</p>'

    # Build Question Cards HTML
    cards_html_parts: list[str] = []
    for item in evaluated:
        is_verified = item.status == "PATTERN_FOUND"
        status_cls = "status-pattern" if is_verified else "status-andon"
        status_label = "PATTERN FOUND IN CODE" if is_verified else "ACTION REQUIRED (ANDON STOP)"
        search_blob = " ".join(
            [
                item.id,
                item.category,
                item.question,
                item.answer_draft,
                item.matched_rule,
                " ".join(c.file_path for c in item.citations),
                " ".join(c.fact_id for c in item.citations),
            ]
        ).lower()

        citations_blocks: list[str] = []
        for cit in item.citations:
            is_scan_level = not cit.file_path
            if is_scan_level:
                loc = "Scan-level fact (repository manifest)"
            else:
                loc = (
                    f"{cit.file_path}:{cit.line_start}"
                    if cit.line_start == cit.line_end
                    else f"{cit.file_path}:{cit.line_start}-{cit.line_end}"
                )
            sig_cls = f"sig-{html.escape(cit.signal)}"
            red_badge = (
                f'<span class="redaction-pill">{cit.redactions_applied} value(s) masked</span>'
                if cit.redactions_applied > 0
                else ""
            )
            has_snippet_content = include_snippets and not is_scan_level and bool(cit.redacted_snippet)
            toggle_btn_html = (
                '<button type="button" class="mini-btn snippet-toggle-btn" data-snippet-toggle aria-expanded="false">View snippet</button>'
                if has_snippet_content
                else ""
            )
            snippet_box_html = (
                (
                    '<div class="snippet-box" data-snippet-box>'
                    '<div class="snippet-banner">Code snippet (known secret patterns masked — review before sharing)</div>'
                    f'<pre><code>{_highlight_redacted(cit.redacted_snippet)}</code></pre>'
                    '</div>'
                )
                if has_snippet_content
                else ""
            )
            file_hash_short = (
                "file:withheld"
                if cit.file_sha256.startswith("withheld")
                else f"file:{html.escape(cit.file_sha256[:12])}"
            )
            hash_meta_html = (
                f'<span title="Manifest SHA-256: {html.escape(cit.file_sha256)}">manifest:{html.escape(cit.file_sha256[:12])}</span>'
                if is_scan_level
                else (
                    f'<span title="File SHA-256: {html.escape(cit.file_sha256)}">{file_hash_short}</span>'
                    + (
                        f' <span title="Snippet SHA-256: {html.escape(cit.snippet_sha256)}">snip:{html.escape(cit.snippet_sha256[:12])}</span>'
                        if (has_snippet_content and cit.snippet_sha256)
                        else ""
                    )
                    + f" {toggle_btn_html}"
                )
            )
            citations_blocks.append(
                f"""
                <div class="citation-item {sig_cls}">
                  <div class="citation-head">
                    <div class="citation-left">
                      <span class="fact-id">{html.escape(cit.fact_id)}</span>
                      <span class="file-loc">{html.escape(loc)}</span>
                      {red_badge}
                    </div>
                    <div class="hash-meta">
                      {hash_meta_html}
                    </div>
                  </div>
                  <div class="ast-summary">{_render_inline_code(cit.summary)}</div>
                  {snippet_box_html}
                </div>
                """
            )

        if citations_blocks:
            evidence_section = f"""
            <div class="evidence-block">
              <div class="evidence-label">Evidence Citations (SHA-256 file reference) ({len(item.citations)})</div>
              {"".join(citations_blocks)}
            </div>
            """
        else:
            evidence_section = """
            <div class="evidence-block empty-evidence">
              <div class="evidence-label">Evidence Citations (SHA-256 file reference) (0)</div>
              <div class="no-evidence-note">No deterministic code or IaC pattern matched this item. Jidoka Andon Stop triggered for manual review.</div>
            </div>
            """

        checklist_html = ""
        if not is_verified and item.human_action_checklist:
            li_items = "".join(f"<li>{html.escape(step)}</li>" for step in item.human_action_checklist)
            checklist_html = f"""
            <div class="andon-box">
              <div class="andon-title">Human Action Checklist to Clear Andon Stop</div>
              <ul>{li_items}</ul>
            </div>
            """

        cards_html_parts.append(
            f"""
            <article class="q-card {status_cls}"
                     data-status="{html.escape(item.status)}"
                     data-category="{html.escape(item.category)}"
                     data-search="{html.escape(search_blob)}">
              <div class="q-header">
                <div class="q-meta">
                  <span class="q-id">{html.escape(item.id)}</span>
                  <span class="cat-chip">{html.escape(item.category)}</span>
                  <span class="rule-chip">{html.escape(item.matched_rule)}</span>
                </div>
                <span class="status-pill {status_cls}">{status_label}</span>
              </div>
              <h3 class="q-title">{html.escape(item.question)}</h3>
              <div class="answer-box">
                <div class="answer-head">
                  <span>Draft Response (review before sending)</span>
                  <button type="button" class="mini-btn" data-copy-text="{html.escape('[DRAFT - static pattern match only; review before sending] ' + item.answer_draft)}">Copy Response</button>
                </div>
                <p class="answer-text">{_render_inline_code(item.answer_draft)}</p>
              </div>
              {checklist_html}
              {evidence_section}
            </article>
            """
        )

    # Prepare structured export payload for CSV export JS (R5-6)
    draft_prefix = "[DRAFT - static pattern match only; review before sending] "
    export_rows = [
        {
            "id": q.id,
            "category": q.category,
            "question": q.question,
            "status": "PATTERN FOUND IN CODE" if q.status == "PATTERN_FOUND" else "ACTION REQUIRED (ANDON STOP)",
            "response_draft": draft_prefix + q.answer_draft,
            "citations": "; ".join(
                (
                    f"{c.fact_id}@scan-level[manifest:{c.file_sha256[:12]}]"
                    if not c.file_path
                    else f"{c.fact_id}@{c.file_path}:{c.line_start}-{c.line_end}[sha256:{c.file_sha256[:12]}]"
                )
                for c in q.citations
            ),
            "manifest_sha256": scan.repository.get("manifest_sha256", ""),
        }
        for q in evaluated
    ]
    export_json = _safe_json_for_script(export_rows)

    disclosure_controls_html = (
        """
          <div class="segmented" role="group" aria-label="Snippet Visibility Toggle">
            <button type="button" id="btn-facts-only" class="seg-btn active" data-mode="facts" aria-pressed="true">
              Facts &amp; Hashes Only
            </button>
            <button type="button" id="btn-snippet" class="seg-btn" data-mode="snippet" aria-pressed="false">
              Redacted Code Snippet
            </button>
          </div>
        """
        if include_snippets
        else """
          <span class="badge-zcr">Facts &amp; Hashes Only (No Source Snippets Embedded)</span>
        """
    )

    git_tracking_note = (
        f"<span>Untracked/ignored files: {int(scan.stats.get('untracked_files_count', 0))} (excluded from positive matches)</span>"
        if git_trusted
        else "<span>Git tracking not checked (run with --trust-git)</span>"
    )
    demo_banner_html = (
        f'<div class="demo-disclaimer" role="note">{html.escape(demo_disclaimer)}</div>'
        if demo_disclaimer
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none';" />
  <title>Aegis-Prep Evidence Room — {repo_name}</title>
  <link rel="icon" type="image/svg+xml" href="{_FAVICON_DATA_URI}" />
  <style>
    :root {{
      --bg-base: #070c18;
      --bg-surface: #0f172a;
      --bg-elevated: #162036;
      --bg-code: #090f1d;
      --border: #24324d;
      --border-soft: #1c2840;
      --text-primary: #f1f5f9;
      --text-secondary: #a8b8cc;
      --text-muted: #8fa3be;
      --emerald: #10b981;
      --emerald-bg: rgba(16, 185, 129, 0.12);
      --emerald-border: rgba(16, 185, 129, 0.35);
      --amber: #f59e0b;
      --amber-bg: rgba(245, 158, 11, 0.12);
      --amber-border: rgba(245, 158, 11, 0.38);
      --rose: #f43f5e;
      --rose-bg: rgba(244, 63, 94, 0.14);
      --sky: #38bdf8;
      --sky-bg: rgba(56, 189, 248, 0.12);
      --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, "Helvetica Neue", Arial, sans-serif;
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    }}

    * {{ box-sizing: border-box; }}

    button:focus-visible,
    input:focus-visible,
    select:focus-visible,
    summary:focus-visible,
    a:focus-visible {{
      outline: 2px solid var(--sky);
      outline-offset: 2px;
    }}

    body {{
      margin: 0;
      background-color: var(--bg-base);
      background-image:
        radial-gradient(rgba(148, 163, 184, 0.085) 1px, transparent 1px),
        radial-gradient(circle at top right, #111f3d 0%, var(--bg-base) 52%);
      background-size: 24px 24px, 100% 100%;
      background-position: 0 0, 0 0;
      color: var(--text-primary);
      font-family: var(--font-sans);
      line-height: 1.55;
      -webkit-font-smoothing: antialiased;
    }}

    .container {{
      max-width: 1220px;
      margin: 0 auto;
      padding: 28px 20px 64px;
    }}

    /* Header */
    .hero {{
      background: linear-gradient(145deg, rgba(22, 32, 54, 0.96), rgba(11, 18, 34, 0.98));
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 26px 28px;
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.06), 0 20px 45px rgba(0, 0, 0, 0.38);
      margin-bottom: 22px;
    }}

    .hero-top {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      margin-bottom: 14px;
    }}

    .brand-row {{
      display: flex;
      align-items: center;
      gap: 12px;
    }}

    .brand-icon {{
      width: 40px;
      height: 40px;
      border-radius: 10px;
      background: linear-gradient(135deg, #10b981, #0ea5e9);
      display: grid;
      place-items: center;
      flex-shrink: 0;
    }}

    .hero h1 {{
      margin: 0;
      font-size: 1.45rem;
      letter-spacing: -0.02em;
      font-weight: 700;
    }}

    .hero-sub {{
      margin: 2px 0 0;
      font-size: 0.88rem;
      color: var(--text-secondary);
    }}

    .badges {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }}

    .badge-zcr {{
      display: inline-flex;
      align-items: center;
      gap: 7px;
      padding: 6px 12px;
      border-radius: 999px;
      font-size: 0.74rem;
      font-weight: 700;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      background: var(--emerald-bg);
      color: #6ee7b7;
      border: 1px solid var(--emerald-border);
    }}

    .badge-zcr.badge-snippets-embedded {{
      background: var(--amber-bg);
      color: #fcd34d;
      border-color: var(--amber-border);
    }}

    .badge-mode {{
      display: inline-flex;
      align-items: center;
      padding: 6px 12px;
      border-radius: 999px;
      font-size: 0.72rem;
      font-weight: 600;
      letter-spacing: 0.05em;
      background: var(--sky-bg);
      color: #7dd3fc;
      border: 1px solid rgba(56, 189, 248, 0.3);
    }}

    .meta-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 12px;
      margin-top: 18px;
      padding-top: 18px;
      border-top: 1px solid var(--border-soft);
    }}

    .meta-cell {{
      background: rgba(9, 15, 29, 0.65);
      border: 1px solid var(--border-soft);
      border-radius: 10px;
      padding: 10px 13px;
    }}

    .meta-label {{
      font-size: 0.71rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--text-muted);
      margin-bottom: 4px;
    }}

    .meta-value {{
      font-size: 0.88rem;
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      color: var(--text-primary);
      word-break: break-all;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }}

    /* Dashboard Summary */
    .summary-grid {{
      display: grid;
      grid-template-columns: 340px 1fr;
      gap: 18px;
      margin-bottom: 22px;
    }}

    @media (max-width: 880px) {{
      .summary-grid {{ grid-template-columns: 1fr; }}
    }}

    .panel {{
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 20px 22px;
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.06), 0 10px 28px rgba(2, 6, 23, 0.28);
    }}

    .panel-title {{
      margin: 0 0 14px;
      font-size: 0.85rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.07em;
      color: var(--text-secondary);
    }}

    .donut-wrap {{
      display: flex;
      align-items: center;
      gap: 20px;
    }}

    .donut-legend {{
      display: flex;
      flex-direction: column;
      gap: 10px;
      flex: 1;
      font-variant-numeric: tabular-nums;
    }}

    .legend-item {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 0.86rem;
      gap: 10px;
    }}

    .legend-dot {{
      display: inline-flex;
      align-items: center;
      gap: 8px;
      color: var(--text-secondary);
    }}

    .dot {{
      width: 10px;
      height: 10px;
      border-radius: 50%;
      display: inline-block;
    }}

    .dot-emerald {{ background: var(--emerald); }}
    .dot-amber {{ background: var(--amber); }}

    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
      gap: 12px;
      margin-bottom: 16px;
    }}

    .kpi-card {{
      background: var(--bg-elevated);
      border: 1px solid var(--border-soft);
      border-radius: 10px;
      padding: 13px 14px;
    }}

    .kpi-num {{
      font-size: 1.55rem;
      font-weight: 700;
      letter-spacing: -0.02em;
      line-height: 1.15;
      font-variant-numeric: tabular-nums;
    }}

    .kpi-num.emerald {{ color: var(--emerald); }}
    .kpi-num.amber {{ color: var(--amber); }}
    .kpi-num.sky {{ color: var(--sky); }}

    .kpi-lbl {{
      font-size: 0.75rem;
      color: var(--text-secondary);
      margin-top: 4px;
    }}

    .progress-bar {{
      height: 10px;
      background: var(--amber);
      border-radius: 999px;
      overflow: hidden;
      display: flex;
    }}

    .progress-pattern {{
      background: var(--emerald);
      height: 100%;
    }}

    .progress-caption {{
      display: flex;
      justify-content: space-between;
      font-size: 0.76rem;
      color: var(--text-secondary);
      margin-top: 6px;
    }}

    /* Subprocessors Collapsible */
    details.sub-panel {{
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 14px 20px;
      margin-bottom: 22px;
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.06);
    }}

    details.sub-panel summary {{
      cursor: pointer;
      font-weight: 600;
      font-size: 0.92rem;
      color: var(--text-primary);
      list-style: none;
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-radius: 8px;
    }}

    details.sub-panel summary::-webkit-details-marker {{ display: none; }}

    .summary-left {{
      display: inline-flex;
      align-items: center;
      gap: 9px;
    }}

    .chevron-icon {{
      width: 16px;
      height: 16px;
      color: var(--text-secondary);
      transition: transform 0.18s ease;
      flex-shrink: 0;
    }}

    details.sub-panel[open] .chevron-icon {{
      transform: rotate(90deg);
      color: var(--sky);
    }}

    .table-wrap {{
      overflow-x: auto;
      margin-top: 14px;
    }}

    .sub-table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.84rem;
    }}

    .sub-table th {{
      text-align: left;
      padding: 9px 10px;
      border-bottom: 1px solid var(--border);
      color: var(--text-muted);
      font-size: 0.73rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
    }}

    .sub-table td {{
      padding: 9px 10px;
      border-bottom: 1px solid var(--border-soft);
      color: var(--text-secondary);
    }}

    .sub-table td strong {{ color: var(--text-primary); }}
    .sub-table td code, .mono {{ font-family: var(--font-mono); font-size: 0.8rem; color: #cbd5e1; }}

    /* Sticky Controls Bar */
    .controls-bar {{
      background: rgba(15, 23, 42, 0.94);
      backdrop-filter: blur(8px);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 16px 18px;
      margin-bottom: 20px;
      display: flex;
      flex-direction: column;
      gap: 14px;
      position: sticky;
      top: 12px;
      z-index: 20;
      box-shadow: 0 12px 30px rgba(0, 0, 0, 0.35);
    }}

    .controls-row {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }}

    .privacy-group {{
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
    }}

    .privacy-label {{
      font-size: 0.76rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--text-secondary);
    }}

    .segmented {{
      display: inline-flex;
      background: var(--bg-code);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 3px;
      gap: 3px;
    }}

    .seg-btn {{
      border: none;
      background: transparent;
      color: var(--text-secondary);
      padding: 7px 13px;
      border-radius: 7px;
      font-size: 0.8rem;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.15s ease;
    }}

    .seg-btn.active {{
      background: #1e293b;
      color: #f8fafc;
      box-shadow: 0 1px 4px rgba(0, 0, 0, 0.4);
    }}

    .seg-btn.active[data-mode="nda"] {{
      background: var(--emerald-bg);
      color: #6ee7b7;
      border: 1px solid var(--emerald-border);
    }}

    .seg-btn.active[data-mode="snippet"] {{
      background: var(--amber-bg);
      color: #fcd34d;
      border: 1px solid var(--amber-border);
    }}

    .filter-row {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
      flex: 1;
    }}

    .search-wrap {{
      position: relative;
      flex: 1;
      min-width: 220px;
      display: flex;
      align-items: center;
    }}

    .search-input, .select-input {{
      background: var(--bg-code);
      border: 1px solid var(--border);
      color: var(--text-primary);
      border-radius: 8px;
      padding: 8px 12px;
      font-size: 0.85rem;
      outline: none;
    }}

    .search-input {{ width: 100%; padding-right: 38px; }}
    .search-input:focus, .select-input:focus {{ border-color: var(--sky); }}

    .kbd-hint {{
      position: absolute;
      right: 9px;
      pointer-events: none;
      font-family: var(--font-mono);
      font-size: 0.72rem;
      font-weight: 600;
      line-height: 1;
      color: var(--text-muted);
      background: rgba(30, 41, 59, 0.9);
      border: 1px solid var(--border);
      border-radius: 5px;
      padding: 4px 6px;
      box-shadow: inset 0 -1px 0 rgba(0, 0, 0, 0.35);
    }}

    .pill-filter {{
      display: inline-flex;
      gap: 6px;
      flex-wrap: wrap;
    }}

    .filter-btn {{
      background: var(--bg-elevated);
      border: 1px solid var(--border);
      color: var(--text-secondary);
      padding: 7px 12px;
      border-radius: 8px;
      font-size: 0.8rem;
      font-weight: 600;
      cursor: pointer;
    }}

    .filter-btn.active {{
      border-color: var(--sky);
      color: #e0f2fe;
      background: rgba(56, 189, 248, 0.16);
    }}

    .export-btn {{
      background: linear-gradient(135deg, #10b981, #059669);
      color: #03150e;
      border: none;
      border-radius: 8px;
      padding: 8px 14px;
      font-size: 0.82rem;
      font-weight: 700;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }}

    .export-btn:hover {{ filter: brightness(1.08); }}

    .mini-btn {{
      background: var(--bg-elevated);
      border: 1px solid var(--border);
      color: var(--text-secondary);
      border-radius: 6px;
      padding: 4px 9px;
      font-size: 0.72rem;
      font-weight: 600;
      cursor: pointer;
    }}

    .mini-btn:hover {{ color: var(--text-primary); border-color: var(--sky); }}

    /* Question Cards */
    .cards-list {{
      display: flex;
      flex-direction: column;
      gap: 16px;
    }}

    .q-card {{
      position: relative;
      overflow: hidden;
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 20px 22px;
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.06), 0 8px 24px rgba(2, 6, 23, 0.28);
      transition: border-color 0.16s ease, box-shadow 0.16s ease;
    }}

    .q-card::before {{
      content: "";
      position: absolute;
      inset: 0 0 auto 0;
      height: 2px;
      background: var(--border);
      pointer-events: none;
    }}

    .q-card.status-pattern {{
      border-color: rgba(16, 185, 129, 0.26);
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.06), 0 0 0 1px rgba(16, 185, 129, 0.06), 0 8px 24px rgba(2, 6, 23, 0.28);
    }}

    .q-card.status-pattern::before {{
      background: linear-gradient(90deg, var(--emerald), rgba(16, 185, 129, 0.12) 65%, transparent);
    }}

    .q-card.status-andon {{
      border-color: rgba(245, 158, 11, 0.28);
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.06), 0 0 0 1px rgba(245, 158, 11, 0.06), 0 8px 24px rgba(2, 6, 23, 0.28);
    }}

    .q-card.status-andon::before {{
      background: linear-gradient(90deg, var(--amber), rgba(245, 158, 11, 0.14) 65%, transparent);
    }}

    .q-card.hidden {{ display: none; }}

    .q-header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      margin-bottom: 10px;
    }}

    .q-meta {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }}

    .q-id {{
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-size: 0.82rem;
      font-weight: 700;
      color: #e2e8f0;
      background: var(--bg-elevated);
      padding: 3px 8px;
      border-radius: 6px;
      border: 1px solid var(--border);
    }}

    .cat-chip {{
      font-size: 0.74rem;
      color: #bae6fd;
      background: rgba(56, 189, 248, 0.12);
      border: 1px solid rgba(56, 189, 248, 0.25);
      padding: 3px 9px;
      border-radius: 999px;
    }}

    .rule-chip {{
      font-family: var(--font-mono);
      font-size: 0.7rem;
      color: var(--text-muted);
    }}

    .status-pill {{
      font-size: 0.73rem;
      font-weight: 800;
      letter-spacing: 0.05em;
      padding: 5px 11px;
      border-radius: 999px;
    }}

    .status-pill.status-pattern {{
      background: var(--emerald-bg);
      color: #6ee7b7;
      border: 1px solid var(--emerald-border);
    }}

    .status-pill.status-andon {{
      background: var(--amber-bg);
      color: #fcd34d;
      border: 1px solid var(--amber-border);
    }}

    .q-title {{
      margin: 0 0 12px;
      font-size: 1.02rem;
      font-weight: 600;
      color: var(--text-primary);
    }}

    .answer-box {{
      background: rgba(9, 15, 29, 0.72);
      border: 1px solid var(--border-soft);
      border-radius: 10px;
      padding: 12px 15px;
      margin-bottom: 12px;
    }}

    .answer-head {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 0.73rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--text-muted);
      margin-bottom: 6px;
    }}

    .answer-text {{
      margin: 0;
      font-size: 0.9rem;
      color: #e2e8f0;
    }}

    .andon-box {{
      background: var(--amber-bg);
      border: 1px solid var(--amber-border);
      border-radius: 10px;
      padding: 12px 16px;
      margin-bottom: 12px;
    }}

    .andon-title {{
      font-size: 0.78rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: #fcd34d;
      margin-bottom: 6px;
    }}

    .andon-box ul {{
      margin: 0;
      padding-left: 18px;
      font-size: 0.85rem;
      color: #fef3c7;
    }}

    .evidence-block {{
      margin-top: 10px;
    }}

    .evidence-label {{
      font-size: 0.74rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--text-muted);
      margin-bottom: 8px;
    }}

    .no-evidence-note {{
      font-size: 0.83rem;
      color: var(--text-secondary);
      font-style: italic;
    }}

    .citation-item {{
      background: var(--bg-elevated);
      border: 1px solid var(--border-soft);
      border-radius: 10px;
      padding: 11px 14px;
      margin-bottom: 8px;
    }}

    .citation-item.sig-risk {{
      border-color: rgba(244, 63, 94, 0.45);
      background: rgba(244, 63, 94, 0.07);
    }}

    .citation-head {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      margin-bottom: 6px;
    }}

    .citation-left {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }}

    .fact-id {{
      font-family: var(--font-mono);
      font-size: 0.74rem;
      font-weight: 700;
      color: #6ee7b7;
      background: rgba(16, 185, 129, 0.14);
      padding: 2px 7px;
      border-radius: 5px;
    }}

    .sig-risk .fact-id {{
      color: #fda4af;
      background: var(--rose-bg);
    }}

    .file-loc {{
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-size: 0.8rem;
      color: #f8fafc;
    }}

    .redaction-pill {{
      font-size: 0.7rem;
      font-weight: 700;
      background: var(--rose-bg);
      color: #fda4af;
      border: 1px solid rgba(244, 63, 94, 0.4);
      padding: 2px 7px;
      border-radius: 999px;
    }}

    .hash-meta {{
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-size: 0.72rem;
      color: var(--text-muted);
    }}

    .ast-summary {{
      font-size: 0.85rem;
      color: #cbd5e1;
    }}

    .inline-code {{
      font-family: var(--font-mono);
      font-size: 0.84em;
      background: #131d33;
      border: 1px solid rgba(148, 163, 184, 0.22);
      border-radius: 5px;
      padding: 1px 5px;
      color: #e2e8f0;
      word-break: break-word;
    }}

    /* Snippet Toggle Behavior (only active when --include-snippets is passed) */
    .snippet-box {{
      display: none;
      margin-top: 10px;
      border-radius: 8px;
      overflow: hidden;
      border: 1px solid var(--border);
      background: var(--bg-code);
    }}

    body.mode-facts-only .citation-item.snippet-open .snippet-box {{
      display: block;
    }}

    body.show-snippets .snippet-box {{
      display: block;
    }}

    body.show-snippets .citation-item.snippet-closed .snippet-box {{
      display: none;
    }}

    .snippet-banner {{
      background: #111c33;
      color: #94a3b8;
      font-size: 0.71rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      padding: 5px 10px;
      border-bottom: 1px solid var(--border-soft);
    }}

    .snippet-box pre {{
      margin: 0;
      padding: 10px 12px;
      max-height: 220px;
      overflow-x: auto;
      overflow-y: auto;
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-size: 0.78rem;
      line-height: 1.5;
      color: #e2e8f0;
    }}

    .redacted-token {{
      background: rgba(244, 63, 94, 0.25);
      color: #fda4af;
      border: 1px solid rgba(244, 63, 94, 0.5);
      border-radius: 4px;
      padding: 0 4px;
      font-weight: 700;
    }}

    .results-count {{
      font-size: 0.8rem;
      font-variant-numeric: tabular-nums;
      color: var(--text-muted);
    }}

    footer {{
      margin-top: 42px;
      padding-top: 20px;
      border-top: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      font-size: 0.82rem;
      color: var(--text-muted);
    }}

    .footer-brand {{
      color: var(--text-secondary);
      font-weight: 600;
    }}

    .muted-note {{ color: var(--text-secondary); font-size: 0.85rem; }}

    .demo-disclaimer {{
      background: rgba(245, 158, 11, 0.1);
      border: 1px solid var(--amber-border);
      border-radius: 10px;
      padding: 10px 14px;
      margin-bottom: 14px;
      font-size: 0.82rem;
      font-weight: 600;
      color: #fde68a;
    }}

    .scope-banner {{
      background: rgba(15, 23, 42, 0.86);
      border: 1px solid var(--border);
      border-left: 3px solid var(--sky);
      border-radius: 12px;
      padding: 14px 18px;
      margin-bottom: 18px;
      font-size: 0.83rem;
      color: var(--text-secondary);
      line-height: 1.55;
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.05);
    }}

    .scope-banner-title {{
      font-size: 0.76rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: #7dd3fc;
      margin-bottom: 6px;
    }}

    .scope-metrics {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px 18px;
      margin-top: 8px;
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-size: 0.76rem;
      color: var(--text-primary);
    }}

    /* Enterprise Audit Print / Save-as-PDF Stylesheet */
    @media print {{
      * {{
        -webkit-print-color-adjust: exact !important;
        print-color-adjust: exact !important;
      }}

      body {{
        background: #ffffff !important;
        color: #0f172a !important;
        font-size: 11px;
        line-height: 1.45;
      }}

      .container {{
        max-width: 100% !important;
        padding: 0 !important;
      }}

      .controls-bar,
      .mini-btn,
      .export-btn,
      .kbd-hint,
      .chevron-icon,
      .snippet-toggle-btn,
      details.sub-panel summary .muted-note {{
        display: none !important;
      }}

      .q-card.hidden {{
        display: block !important;
      }}

      .hero,
      .demo-disclaimer,
      .scope-banner,
      .panel,
      .kpi-card,
      .meta-cell,
      details.sub-panel,
      .q-card,
      .answer-box,
      .citation-item,
      .snippet-box {{
        background: #ffffff !important;
        color: #0f172a !important;
        border-color: #cbd5e1 !important;
        box-shadow: none !important;
      }}

      .scope-banner-title,
      .scope-metrics {{
        color: #0f172a !important;
      }}

      .hero,
      .panel,
      .q-card,
      .andon-box,
      .citation-item,
      .sub-table tr {{
        break-inside: avoid;
        page-break-inside: avoid;
      }}

      .hero h1,
      .q-title,
      .sub-table td strong,
      .file-loc,
      .meta-value,
      .answer-text,
      .ast-summary,
      .legend-item strong {{
        color: #0f172a !important;
      }}

      .hero-sub,
      .panel-title,
      .meta-label,
      .kpi-lbl,
      .legend-dot,
      .progress-caption,
      .answer-head,
      .evidence-label,
      .hash-meta,
      .rule-chip,
      .sub-table th,
      .sub-table td,
      .sub-table td code,
      .mono,
      .no-evidence-note,
      footer,
      .footer-brand {{
        color: #334155 !important;
      }}

      svg text {{
        fill: #0f172a !important;
      }}

      .badge-zcr,
      .status-pill.status-pattern,
      .fact-id {{
        background: #ecfdf5 !important;
        color: #065f46 !important;
        border-color: #10b981 !important;
      }}

      .badge-mode,
      .cat-chip {{
        background: #f0f9ff !important;
        color: #075985 !important;
        border-color: #7dd3fc !important;
      }}

      .status-pill.status-andon,
      .andon-box {{
        background: #fffbeb !important;
        color: #92400e !important;
        border-color: #f59e0b !important;
      }}

      .andon-title,
      .andon-box ul {{
        color: #78350f !important;
      }}

      .q-id {{
        background: #f1f5f9 !important;
        color: #0f172a !important;
        border-color: #cbd5e1 !important;
      }}

      .inline-code {{
        background: #f1f5f9 !important;
        color: #0f172a !important;
        border-color: #cbd5e1 !important;
      }}

      .sig-risk {{
        background: #fff1f2 !important;
        border-color: #fda4af !important;
      }}

      .sig-risk .fact-id,
      .redaction-pill,
      .redacted-token {{
        background: #ffe4e6 !important;
        color: #9f1239 !important;
        border-color: #f43f5e !important;
      }}

      .snippet-banner {{
        background: #f1f5f9 !important;
        color: #334155 !important;
        border-bottom-color: #cbd5e1 !important;
      }}

      .snippet-box pre {{
        max-height: none !important;
        overflow: visible !important;
        white-space: pre-wrap !important;
        word-break: break-word !important;
        color: #0f172a !important;
        background: #f8fafc !important;
      }}
    }}
  </style>
</head>
<body class="mode-facts-only">
  <div class="container">
    {demo_banner_html}
    <header class="hero">
      <div class="hero-top">
        <div class="brand-row">
          <div class="brand-icon" aria-hidden="true">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#07111e" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
              <path d="m9 12 2 2 4-4"/>
            </svg>
          </div>
          <div>
            <h1>Aegis-Prep — Security Evidence Room</h1>
            <p class="hero-sub">Static pattern report with SHA-256 file references — not a security assessment</p>
          </div>
        </div>
        <div class="badges">
          <span class="badge-zcr{" badge-snippets-embedded" if include_snippets else ""}">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
              <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
              <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
            </svg>
            {"LOCAL-ONLY / MASKED SNIPPETS EMBEDDED" if include_snippets else "LOCAL-ONLY / NO SOURCE SNIPPETS"}
          </span>
          <span class="badge-mode">{mode_badge}</span>
        </div>
      </div>

      <div class="meta-grid">
        <div class="meta-cell">
          <div class="meta-label">Target Repository</div>
          <div class="meta-value">{repo_display}</div>
        </div>
        <div class="meta-cell">
          <div class="meta-label">Git Commit Hash</div>
          <div class="meta-value" title="{git_commit_title}">{git_commit_display}</div>
        </div>
        <div class="meta-cell">
          <div class="meta-label">Scanned At (UTC)</div>
          <div class="meta-value">{scanned_at} · {files_scanned} files</div>
        </div>
        <div class="meta-cell">
          <div class="meta-label">SHA-256 Manifest</div>
          <div class="meta-value">
            <span title="{manifest_sha}">{manifest_sha[:18]}…</span>
            <button type="button" class="mini-btn" data-copy-text="{manifest_sha}">Copy SHA-256</button>
          </div>
        </div>
      </div>
    </header>

    <section class="scope-banner" aria-label="Scope and Limitations">
      <div class="scope-banner-title">Scope &amp; Limitations</div>
      <div>
        This report is generated by heuristic static pattern matching and is <strong>not an audit, security certification, or legal guarantee</strong>.
        Supported static analyzers cover <strong>Python (AST)</strong>, <strong>JavaScript/TypeScript (lexical/regex)</strong>, <strong>Terraform <code>resource</code> blocks</strong>, <strong>Dockerfiles</strong>, and 3 dependency manifests (<code>requirements.txt</code>, <code>pyproject.toml</code>, <code>package.json</code>).
        All draft responses require <strong>human review before sending</strong> to customers or auditors.
        <code>manifest_sha256</code> is computed over all scanned files; <code>scan_facts.json</code> <code>file_hashes</code> includes cited files only by default (pass <code>--full-manifest</code> for all files).
        Masking applies broadly to secret-like shapes in snippet windows and may include non-secret values such as URLs or placeholders ({redactions_total} value(s) masked in snippet windows).
      </div>
      <div class="scope-metrics">
        <span>Scanned: {files_scanned}</span>
        <span>Non-production isolated: {non_prod_count}</span>
        <span>Skipped (&gt;2 MiB): {skipped_large_count}</span>
        <span>Skipped (binary): {skipped_binary_count}</span>
        <span>Skipped (UTF-16): {skipped_utf16_count}</span>
        <span>Parse failed: {parse_failed_count}</span>
        <span>Truncated lines (&gt;20k chars): {truncated_lines_count}</span>
        <span>Unreadable files/dirs: {unreadable_files_count}</span>
        <span>Excluded dirs: {excluded_dirs_count}</span>
        {git_tracking_note}
      </div>
    </section>

    <section class="summary-grid" aria-label="Scan Summary">
      <div class="panel">
        <h2 class="panel-title">Pattern Match Result</h2>
        <div class="donut-wrap">
          <svg width="132" height="132" viewBox="0 0 132 132" role="img" aria-label="Pattern Match Donut Chart">
            <circle cx="66" cy="66" r="{radius:.1f}" fill="none" stroke="#1e293b" stroke-width="14" />
            <circle cx="66" cy="66" r="{radius:.1f}" fill="none" stroke="#f59e0b" stroke-width="14"
                    stroke-dasharray="{andon_arc:.2f} {circumference:.2f}"
                    stroke-dashoffset="-{verified_arc:.2f}"
                    transform="rotate(-90 66 66)" />
            <circle cx="66" cy="66" r="{radius:.1f}" fill="none" stroke="#10b981" stroke-width="14"
                    stroke-dasharray="{verified_arc:.2f} {circumference:.2f}"
                    stroke-dashoffset="0"
                    transform="rotate(-90 66 66)" />
            <text x="66" y="63" text-anchor="middle" fill="#f8fafc" font-size="22" font-weight="700">{verified_pct:.0f}%</text>
            <text x="66" y="80" text-anchor="middle" fill="#94a3b8" font-size="10" font-weight="600">MATCHED</text>
          </svg>
          <div class="donut-legend">
            <div class="legend-item">
              <span class="legend-dot"><span class="dot dot-emerald"></span>Pattern Found</span>
              <strong>{pattern_found_count} ({verified_pct:.1f}%)</strong>
            </div>
            <div class="legend-item">
              <span class="legend-dot"><span class="dot dot-amber"></span>Andon Stop</span>
              <strong>{andon_count} ({andon_pct:.1f}%)</strong>
            </div>
            <div class="legend-item">
              <span class="legend-dot">Total Questions</span>
              <strong>{total_q}</strong>
            </div>
          </div>
        </div>
      </div>

      <div class="panel">
        <h2 class="panel-title">Scan Summary</h2>
        <div class="kpi-grid">
          <div class="kpi-card">
            <div class="kpi-num emerald">{pattern_found_count}</div>
            <div class="kpi-lbl">PATTERN FOUND IN CODE</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-num amber">{andon_count}</div>
            <div class="kpi-lbl">ACTION REQUIRED (ANDON STOP)</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-num sky">{total_facts}</div>
            <div class="kpi-lbl">Extracted AST / IaC Facts</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-num">{distinct_sdk_count}</div>
            <div class="kpi-lbl">Detected third-party SDKs</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-num">{hardcoded_secrets_count}</div>
            <div class="kpi-lbl">Hardcoded-credential pattern matches</div>
          </div>
        </div>
        <div class="progress-bar" aria-hidden="true">
          <div class="progress-pattern" style="width: {verified_pct:.1f}%"></div>
        </div>
        <div class="progress-caption">
          <span>Pattern Found in Code: {pattern_found_count}/{total_q}</span>
          <span>Human Action Required (Andon Stop): {andon_count}/{total_q}</span>
        </div>
      </div>
    </section>

    <details class="sub-panel">
      <summary>
        <span class="summary-left">
          <svg class="chevron-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <polyline points="9 18 15 12 9 6"></polyline>
          </svg>
          <span>Detected third-party SDKs ({distinct_sdk_count} distinct known-SDK package(s); {len(scan.subprocessors)} manifest entries)</span>
        </span>
        <span class="muted-note">Click to expand / collapse</span>
      </summary>
      {subprocessor_html}
    </details>

    <section class="controls-bar" aria-label="Report Controls">
      <div class="controls-row">
        <div class="privacy-group">
          <span class="privacy-label">Disclosure Mode:</span>
          {disclosure_controls_html}
        </div>
        <div style="display:flex; align-items:center; gap:12px;">
          <span class="results-count" id="results-count">Showing {total_q} of {total_q} items</span>
          <button type="button" class="export-btn" id="btn-export-csv">Export CSV</button>
        </div>
      </div>

      <div class="controls-row">
        <div class="filter-row">
          <div class="search-wrap">
            <input type="search" id="search-input" class="search-input" aria-label="Search questions, controls, file paths, or fact IDs" placeholder="Search question ID, control, file path, or fact ID..." />
            <kbd class="kbd-hint" aria-hidden="true">/</kbd>
          </div>
          <select id="category-select" class="select-input" aria-label="Filter by category">
            <option value="ALL">All Categories ({len(categories)})</option>
            {category_options}
          </select>
          <div class="pill-filter" role="group" aria-label="Filter by status">
            <button type="button" class="filter-btn active" data-status-filter="ALL" aria-pressed="true">All ({total_q})</button>
            <button type="button" class="filter-btn" data-status-filter="PATTERN_FOUND" aria-pressed="false">Pattern Found ({pattern_found_count})</button>
            <button type="button" class="filter-btn" data-status-filter="ANDON_STOP" aria-pressed="false">Andon Stop ({andon_count})</button>
          </div>
        </div>
      </div>
    </section>

    <main class="cards-list" id="cards-list">
      {"".join(cards_html_parts)}
    </main>

    <footer>
      <div class="footer-brand">Structured with Aegis-Prep — Open-Source Offline Security Questionnaire Triage CLI</div>
      <div>Manifest SHA-256: <code>{manifest_sha[:16]}</code> · 100% Standalone HTML (Zero External CDN)</div>
    </footer>
  </div>

  <script>
    (function () {{
      const exportRows = {export_json};

      // Snippet Visibility Toggle (only present when --include-snippets is enabled)
      const btnFactsOnly = document.getElementById("btn-facts-only");
      const btnSnippet = document.getElementById("btn-snippet");
      const citationItems = Array.from(document.querySelectorAll(".citation-item"));

      function syncCitationToggleButtons() {{
        const globalShow = document.body.classList.contains("show-snippets");
        citationItems.forEach((item) => {{
          const btn = item.querySelector("[data-snippet-toggle]");
          if (!btn) return;
          const isVisible = globalShow
            ? !item.classList.contains("snippet-closed")
            : item.classList.contains("snippet-open");
          btn.textContent = isVisible ? "Hide snippet" : "View snippet";
          btn.setAttribute("aria-expanded", String(isVisible));
        }});
      }}

      function setDisclosureMode(mode) {{
        const showSnippets = mode === "snippet" && Boolean(btnSnippet);
        document.body.classList.toggle("show-snippets", showSnippets);
        document.body.classList.toggle("mode-facts-only", !showSnippets);
        if (btnFactsOnly) {{
          btnFactsOnly.classList.toggle("active", !showSnippets);
          btnFactsOnly.setAttribute("aria-pressed", String(!showSnippets));
        }}
        if (btnSnippet) {{
          btnSnippet.classList.toggle("active", showSnippets);
          btnSnippet.setAttribute("aria-pressed", String(showSnippets));
        }}
        citationItems.forEach((item) => {{
          item.classList.remove("snippet-open", "snippet-closed");
        }});
        syncCitationToggleButtons();
      }}

      if (btnFactsOnly) btnFactsOnly.addEventListener("click", () => setDisclosureMode("facts"));
      if (btnSnippet) btnSnippet.addEventListener("click", () => setDisclosureMode("snippet"));

      citationItems.forEach((item) => {{
        const btn = item.querySelector("[data-snippet-toggle]");
        if (!btn) return;
        btn.addEventListener("click", () => {{
          const globalShow = document.body.classList.contains("show-snippets");
          if (globalShow) {{
            item.classList.toggle("snippet-closed");
          }} else {{
            item.classList.toggle("snippet-open");
          }}
          syncCitationToggleButtons();
        }});
      }});

      // Search, Category & Status Filtering
      const searchInput = document.getElementById("search-input");
      const categorySelect = document.getElementById("category-select");
      const statusButtons = Array.from(document.querySelectorAll("[data-status-filter]"));
      const cards = Array.from(document.querySelectorAll(".q-card"));
      const resultsCount = document.getElementById("results-count");
      let activeStatus = "ALL";

      function applyFilters() {{
        const query = (searchInput.value || "").trim().toLowerCase();
        const cat = categorySelect.value;
        let visible = 0;

        cards.forEach((card) => {{
          const matchesStatus = activeStatus === "ALL" || card.dataset.status === activeStatus;
          const matchesCat = cat === "ALL" || card.dataset.category === cat;
          const matchesQuery = !query || (card.dataset.search || "").includes(query);
          const show = matchesStatus && matchesCat && matchesQuery;
          card.classList.toggle("hidden", !show);
          if (show) visible += 1;
        }});

        resultsCount.textContent = "Showing " + visible + " of " + cards.length + " items";
      }}

      searchInput.addEventListener("input", applyFilters);
      categorySelect.addEventListener("change", applyFilters);
      statusButtons.forEach((btn) => {{
        btn.addEventListener("click", () => {{
          activeStatus = btn.dataset.statusFilter;
          statusButtons.forEach((b) => {{
            const isActive = b === btn;
            b.classList.toggle("active", isActive);
            b.setAttribute("aria-pressed", String(isActive));
          }});
          applyFilters();
        }});
      }});

      // Developer Micro-UX: '/' focuses search; Escape clears & re-filters
      document.addEventListener("keydown", (e) => {{
        const active = document.activeElement;
        const isEditable =
          active &&
          (active.tagName === "INPUT" ||
            active.tagName === "TEXTAREA" ||
            active.tagName === "SELECT" ||
            active.isContentEditable);

        if (e.key === "/" && !e.ctrlKey && !e.metaKey && !e.altKey && !isEditable) {{
          e.preventDefault();
          searchInput.focus();
          searchInput.select();
        }} else if (e.key === "Escape" && active === searchInput) {{
          if (searchInput.value) {{
            searchInput.value = "";
            applyFilters();
          }} else {{
            searchInput.blur();
          }}
        }}
      }});

      // Print Support: temporarily expand collapsed <details class="sub-panel"> during PDF export
      const subPanels = Array.from(document.querySelectorAll("details.sub-panel"));
      const priorSubPanelStates = new Map();
      window.addEventListener("beforeprint", () => {{
        subPanels.forEach((el) => {{
          priorSubPanelStates.set(el, el.open);
          el.open = true;
        }});
      }});
      window.addEventListener("afterprint", () => {{
        subPanels.forEach((el) => {{
          if (priorSubPanelStates.has(el)) {{
            el.open = priorSubPanelStates.get(el);
          }}
        }});
        priorSubPanelStates.clear();
      }});

      // Enforce strict initial state: Facts-only view + ALL cards visible
      setDisclosureMode("facts");
      applyFilters();

      // Copy Buttons (with file:// fallback via hidden textarea + execCommand)
      function copyTextToClipboard(text, btn) {{
        const confirmCopied = () => {{
          const orig = btn.textContent;
          btn.textContent = "Copied!";
          setTimeout(() => {{ btn.textContent = orig; }}, 1400);
        }};
        const fallbackCopy = () => {{
          const ta = document.createElement("textarea");
          ta.value = text;
          ta.setAttribute("readonly", "");
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.select();
          try {{
            if (document.execCommand("copy")) confirmCopied();
          }} finally {{
            document.body.removeChild(ta);
          }}
        }};
        if (navigator.clipboard && navigator.clipboard.writeText) {{
          navigator.clipboard.writeText(text).then(confirmCopied).catch(fallbackCopy);
        }} else {{
          fallbackCopy();
        }}
      }}

      document.querySelectorAll("[data-copy-text]").forEach((btn) => {{
        btn.addEventListener("click", () => {{
          const text = btn.getAttribute("data-copy-text") || "";
          copyTextToClipboard(text, btn);
        }});
      }});

      // CSV Export (RFC-4180 compliant with spreadsheet formula neutralization + UTF-8 BOM)
      function csvCell(val) {{
        let s = String(val == null ? "" : val);
        if (/^[=+\\-@\\t\\r]/.test(s)) {{
          s = "'" + s;
        }}
        return '"' + s.replace(/"/g, '""') + '"';
      }}

      document.getElementById("btn-export-csv").addEventListener("click", () => {{
        const headers = ["ID", "Category", "Question", "Status", "Response_Draft", "Evidence_Citations", "Manifest_SHA256"];
        const lines = [headers.map(csvCell).join(",")];
        exportRows.forEach((row) => {{
          lines.push([
            row.id,
            row.category,
            row.question,
            row.status,
            row.response_draft,
            row.citations,
            row.manifest_sha256
          ].map(csvCell).join(","));
        }});
        const blob = new Blob(["\\uFEFF" + lines.join("\\r\\n")], {{ type: "text/csv;charset=utf-8;" }});
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "aegis_prep_draft_triage.csv";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
      }});
    }})();
  </script>
</body>
</html>
"""
