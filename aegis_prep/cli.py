"""Command-line interface for Aegis-Prep."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from aegis_prep import __version__
from aegis_prep.extractor import scan_repository
from aegis_prep.html_builder import build_html_report
from aegis_prep.matcher import load_questions, match_questionnaire


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis-prep",
        description=(
            "Aegis-Prep: Local-first, offline CLI that maps static code/IaC patterns to a "
            "security-questionnaire starter baseline, with Jidoka Andon-Stop for everything it cannot match."
        ),
    )
    parser.add_argument("--version", action="version", version=f"aegis-prep {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_cmd = subparsers.add_parser(
        "scan",
        help="Scan a local Git repository and evaluate a buyer security questionnaire.",
    )
    scan_cmd.add_argument(
        "--repo",
        required=True,
        help="Path to the local repository directory to scan.",
    )
    scan_cmd.add_argument(
        "--questions",
        default=None,
        help="Optional path to buyer questionnaire CSV (defaults to built-in 30-question AI/SaaS starter baseline).",
    )
    scan_cmd.add_argument(
        "--out",
        default="./dist",
        help="Output directory for scan_facts.json and evidence_room_report.html (default: ./dist).",
    )
    scan_cmd.add_argument(
        "--offline",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    scan_cmd.add_argument(
        "--include-snippets",
        action="store_true",
        help=(
            "Include masked code snippets in scan_facts.json and evidence_room_report.html (omitted by default). "
            "Uses a limited pattern set for masking; undetected secrets may remain — review before sharing."
        ),
    )
    scan_cmd.add_argument(
        "--strip-snippets",
        action="store_true",
        help="Deprecated (snippets are now omitted by default; kept only for compatibility).",
    )
    scan_cmd.add_argument(
        "--demo-disclaimer",
        default=None,
        help="Optional disclaimer banner text rendered at the top of the HTML report.",
    )
    scan_cmd.add_argument(
        "--trust-git",
        action="store_true",
        help="For repositories with a trusted .git/config only (clean/smudge filters may still run). Enables hardened git dirty check and tracked-file filtering.",
    )
    scan_cmd.add_argument(
        "--full-manifest",
        action="store_true",
        help=(
            "Include SHA-256 hashes for all scanned files in scan_facts.json file_hashes "
            "(by default, file_hashes includes only files cited by extracted facts; manifest_sha256 always covers all files)."
        ),
    )
    scan_cmd.add_argument(
        "--fail-on",
        choices=("none", "risk", "andon"),
        default="none",
        help="CI exit-code gate: none (default: exit 0 on scan success), risk (exit 2 if any risk finding), andon (exit 2 on risk, exit 1 on ANDON_STOP). Input errors always exit 3.",
    )

    return parser


def run_scan(
    repo: str | Path,
    questions_csv: str | Path | None,
    out_dir: str | Path,
    *,
    offline: bool = True,
    include_snippets: bool = False,
    demo_disclaimer: str | None = None,
    trust_git: bool = False,
    full_manifest: bool = False,
) -> dict[str, object]:
    """Execute the full offline scan -> match -> emit pipeline and return summary metadata."""
    _ = offline
    output_path = Path(out_dir).resolve()
    facts_path = output_path / "scan_facts.json"
    html_path = output_path / "evidence_room_report.html"
    scan_result = scan_repository(repo, trust_git=trust_git, exclude_paths=(facts_path, html_path))
    questions = load_questions(questions_csv)

    evaluated = match_questionnaire(questions, scan_result, offline=True)

    output_path.mkdir(parents=True, exist_ok=True)

    # Persist scan_facts.json (omits redacted_snippet and non-cited file_hashes by default)
    payload = scan_result.to_dict(include_snippets=include_snippets, full_manifest=full_manifest)
    payload["tool"]["include_snippets"] = include_snippets
    payload["tool"]["source_snippets_embedded"] = include_snippets
    payload["tool"]["full_manifest"] = full_manifest
    payload["questionnaire_summary"] = {
        "total_questions": len(evaluated),
        "pattern_found_count": sum(1 for q in evaluated if q.status == "PATTERN_FOUND"),
        "andon_stop_count": sum(1 for q in evaluated if q.status == "ANDON_STOP"),
        "offline_mode": True,
        "results": [q.to_dict(include_snippets=include_snippets) for q in evaluated],
    }
    facts_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    html_content = build_html_report(
        scan_result,
        evaluated,
        include_snippets=include_snippets,
        demo_disclaimer=demo_disclaimer,
    )
    html_path.write_text(html_content, encoding="utf-8")

    pattern_found = sum(1 for q in evaluated if q.status == "PATTERN_FOUND")
    andon = len(evaluated) - pattern_found
    risk_facts_count = sum(1 for f in scan_result.facts if f.signal == "risk")

    return {
        "facts_path": str(facts_path),
        "html_path": str(html_path),
        "files_scanned": scan_result.repository["files_scanned"],
        "manifest_sha256": scan_result.repository["manifest_sha256"],
        "total_facts": scan_result.stats["total_facts"],
        "subprocessors_count": scan_result.stats["subprocessors_count"],
        "redactions_applied": scan_result.stats["total_redactions_applied"],
        "risk_facts_count": risk_facts_count,
        "total_questions": len(evaluated),
        "pattern_found_count": pattern_found,
        "andon_stop_count": andon,
        "offline_mode": True,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        if args.strip_snippets:
            print(
                "[Aegis-Prep] Warning: --strip-snippets is deprecated; code snippets are now omitted by default.",
                file=sys.stderr,
            )
        try:
            summary = run_scan(
                repo=args.repo,
                questions_csv=args.questions,
                out_dir=args.out,
                offline=True,
                include_snippets=args.include_snippets and not args.strip_snippets,
                demo_disclaimer=args.demo_disclaimer,
                trust_git=args.trust_git,
                full_manifest=args.full_manifest,
            )
        except (FileNotFoundError, ValueError, OSError) as exc:
            print(f"[Aegis-Prep] Error: {exc}", file=sys.stderr)
            return 3
        print("[Aegis-Prep] Mode: OFFLINE DETERMINISTIC")
        print(f"[Aegis-Prep] Scanned {summary['files_scanned']} files | Manifest SHA-256: {summary['manifest_sha256'][:16]}...")
        print(
            f"[Aegis-Prep] Extracted {summary['total_facts']} facts | "
            f"{summary['subprocessors_count']} detected third-party SDKs | "
            f"{summary['redactions_applied']} secret redaction(s)"
        )
        print(
            f"[Aegis-Prep] Questionnaire: {summary['pattern_found_count']} PATTERN FOUND IN CODE / "
            f"{summary['andon_stop_count']} ACTION REQUIRED (ANDON STOP) "
            f"(Total: {summary['total_questions']})"
        )
        print(f"[Aegis-Prep] Wrote: {summary['facts_path']}")
        print(f"[Aegis-Prep] Wrote: {summary['html_path']}")

        if args.fail_on in ("risk", "andon") and int(summary["risk_facts_count"]) > 0:
            return 2
        if args.fail_on == "andon" and int(summary["andon_stop_count"]) > 0:
            return 1
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
