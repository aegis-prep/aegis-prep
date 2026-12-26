"""Command-line interface for Aegis-Prep."""

from __future__ import annotations

import argparse
import json
import os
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
        description="Aegis-Prep: Local-first, zero-code-retention B2B security questionnaire verification engine.",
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
        help="Optional path to buyer questionnaire CSV (defaults to built-in 30 CAIQ+AI questions).",
    )
    scan_cmd.add_argument(
        "--out",
        default="./dist",
        help="Output directory for scan_facts.json and evidence_room_report.html (default: ./dist).",
    )
    scan_cmd.add_argument(
        "--offline",
        action="store_true",
        help="Force 100%% offline deterministic matching (never calls external LLM APIs).",
    )
    scan_cmd.add_argument(
        "--strip-snippets",
        action="store_true",
        help="Physically omit all source code snippets from evidence_room_report.html for strict external NDA sharing.",
    )
    scan_cmd.add_argument(
        "--gemini-model",
        default="gemini-2.5-flash",
        help="Gemini model name when GEMINI_API_KEY is set and --offline is omitted.",
    )

    return parser


def run_scan(
    repo: str | Path,
    questions_csv: str | Path | None,
    out_dir: str | Path,
    *,
    offline: bool = False,
    gemini_model: str = "gemini-2.5-flash",
    strip_snippets: bool = False,
) -> dict[str, object]:
    """Execute the full scan -> match -> emit pipeline and return summary metadata."""
    scan_result = scan_repository(repo)
    questions = load_questions(questions_csv)

    effective_offline = offline or not bool(os.environ.get("GEMINI_API_KEY", "").strip())
    evaluated = match_questionnaire(
        questions,
        scan_result,
        offline=effective_offline,
        gemini_model=gemini_model,
    )

    output_path = Path(out_dir).resolve()
    output_path.mkdir(parents=True, exist_ok=True)

    facts_path = output_path / "scan_facts.json"
    html_path = output_path / "evidence_room_report.html"

    # Persist scan_facts.json with full facts + evaluation summary
    payload = scan_result.to_dict()
    payload["questionnaire_summary"] = {
        "total_questions": len(evaluated),
        "verified_count": sum(1 for q in evaluated if q.status == "VERIFIED"),
        "andon_stop_count": sum(1 for q in evaluated if q.status == "ANDON_STOP"),
        "offline_mode": effective_offline,
        "results": [q.to_dict() for q in evaluated],
    }
    facts_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    html_content = build_html_report(scan_result, evaluated, strip_snippets=strip_snippets)
    html_path.write_text(html_content, encoding="utf-8")

    verified = sum(1 for q in evaluated if q.status == "VERIFIED")
    andon = len(evaluated) - verified

    return {
        "facts_path": str(facts_path),
        "html_path": str(html_path),
        "files_scanned": scan_result.repository["files_scanned"],
        "manifest_sha256": scan_result.repository["manifest_sha256"],
        "total_facts": scan_result.stats["total_facts"],
        "subprocessors_count": scan_result.stats["subprocessors_count"],
        "redactions_applied": scan_result.stats["total_redactions_applied"],
        "total_questions": len(evaluated),
        "verified_count": verified,
        "andon_stop_count": andon,
        "offline_mode": effective_offline,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        summary = run_scan(
            repo=args.repo,
            questions_csv=args.questions,
            out_dir=args.out,
            offline=args.offline,
            gemini_model=args.gemini_model,
            strip_snippets=args.strip_snippets,
        )
        mode_str = "OFFLINE DETERMINISTIC" if summary["offline_mode"] else "GEMINI FACTS-ONLY (ZERO CODE)"
        print(f"[Aegis-Prep] Mode: {mode_str}")
        print(f"[Aegis-Prep] Scanned {summary['files_scanned']} files | Manifest SHA-256: {summary['manifest_sha256'][:16]}...")
        print(
            f"[Aegis-Prep] Extracted {summary['total_facts']} facts | "
            f"{summary['subprocessors_count']} subprocessors | "
            f"{summary['redactions_applied']} secret redaction(s)"
        )
        print(
            f"[Aegis-Prep] Questionnaire: {summary['verified_count']} CODE VERIFIED / "
            f"{summary['andon_stop_count']} ACTION REQUIRED (ANDON STOP) "
            f"(Total: {summary['total_questions']})"
        )
        print(f"[Aegis-Prep] Wrote: {summary['facts_path']}")
        print(f"[Aegis-Prep] Wrote: {summary['html_path']}")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
