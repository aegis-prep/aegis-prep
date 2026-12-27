"""Command-line interface for Aegis-Prep."""

from __future__ import annotations

import argparse
import csv
import json
import os
import stat
import sys
import tempfile
from pathlib import Path
from typing import NoReturn, Sequence

from aegis_prep import __version__
from aegis_prep.extractor import scan_repository
from aegis_prep.html_builder import build_html_report
from aegis_prep.matcher import load_questions, match_questionnaire

_JSON_DISCLAIMER = (
    "Heuristic static pattern matching only. This output is not an audit, certification, or legal guarantee; "
    "every item requires human review before external submission."
)


class _AegisArgumentParser(argparse.ArgumentParser):
    """ArgumentParser subclass whose usage errors exit with code 3 (distinct from --fail-on risk exit code 2; R5-11)."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(3, f"{self.prog}: error: {message}\n")


def _build_parser() -> argparse.ArgumentParser:
    parser = _AegisArgumentParser(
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
        help="Scan a local repository and map static patterns to the built-in 30-question baseline (custom CSV rows always halt for human review).",
    )
    scan_cmd.add_argument(
        "--repo",
        required=True,
        help="Path to the local repository directory to scan.",
    )
    scan_cmd.add_argument(
        "--questions",
        default=None,
        help="Optional questionnaire CSV. Only rows whose ID and wording exactly match a built-in AP-01..AP-30 question can match; all other rows halt as ANDON_STOP.",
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
        help=(
            "Use ONLY on repositories you trust: invokes local `git` (with `GIT_ALLOW_PROTOCOL=none` and `GIT_NO_LAZY_FETCH=1`), "
            "but commands configured in `.git/config` (such as clean/smudge filters) can still execute. "
            "Enables dirty-tree checks and excludes untracked/ignored files from positive matches."
        ),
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
        help=(
            "CI exit-code gate: none (default: exit 0 on scan success), risk (exit 2 if any risk finding; recommended for CI), "
            "andon (exit 2 on risk, exit 1 on ANDON_STOP — note: always exits 1 on the built-in 30-question baseline because "
            "human-attestation items such as AP-01 and AP-09 always halt). Input errors always exit 3."
        ),
    )

    return parser


def _sanitize_utf8_text(text: str) -> str:
    """Replace any lone surrogates so UTF-8 encoding never raises UnicodeEncodeError (A-5)."""
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return text.encode("utf-8", errors="backslashreplace").decode("utf-8", errors="replace")


def _check_not_symlink(path: Path, label: str) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing to write {label} through symlink: {path}")


def _atomic_write_pair(
    output_path: Path,
    facts_path: Path,
    facts_bytes: bytes,
    html_path: Path,
    html_bytes: bytes,
) -> None:
    """Write both output files via temp files in output_path and replace atomically after symlink re-check (A-6)."""
    _check_not_symlink(facts_path, "scan_facts.json")
    _check_not_symlink(html_path, "evidence_room_report.html")

    tmp_facts: Path | None = None
    tmp_html: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=output_path, prefix=".aegis_facts_", suffix=".tmp", delete=False) as tf1:
            tf1.write(facts_bytes)
            tf1.flush()
            tmp_facts = Path(tf1.name)
        with tempfile.NamedTemporaryFile(dir=output_path, prefix=".aegis_html_", suffix=".tmp", delete=False) as tf2:
            tf2.write(html_bytes)
            tf2.flush()
            tmp_html = Path(tf2.name)
        _check_not_symlink(facts_path, "scan_facts.json")
        _check_not_symlink(html_path, "evidence_room_report.html")
        os.replace(tmp_facts, facts_path)
        tmp_facts = None
        os.replace(tmp_html, html_path)
        tmp_html = None
    finally:
        for leftover in (tmp_facts, tmp_html):
            if leftover is not None:
                try:
                    leftover.unlink(missing_ok=True)
                except OSError:
                    pass


def _check_out_no_repo_symlink(repo_root: Path, raw_out: Path) -> None:
    """A-6 & R5-53: Refuse --out if it or any intermediate path component inside target repo is a symlink."""
    abs_no_resolve = Path(os.path.abspath(str(raw_out)))
    prefixes = list(reversed(abs_no_resolve.parents)) + [abs_no_resolve]
    for cur in prefixes:
        if cur == cur.parent:
            continue
        try:
            st = os.lstat(cur)
        except OSError:
            break
        if stat.S_ISLNK(st.st_mode):
            parent_res = cur.parent.resolve()
            if parent_res == repo_root or repo_root in parent_res.parents:
                raise ValueError(
                    f"Refusing to use output path traversing symlink inside target repository: {raw_out}"
                )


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
    if not str(repo).strip():
        raise ValueError("Target repository path (--repo) must not be empty.")
    repo_root = Path(repo).resolve()
    raw_out = Path(out_dir)

    _check_out_no_repo_symlink(repo_root, raw_out)

    output_path = raw_out.resolve()
    facts_path = output_path / "scan_facts.json"
    html_path = output_path / "evidence_room_report.html"
    _check_not_symlink(facts_path, "scan_facts.json")
    _check_not_symlink(html_path, "evidence_room_report.html")

    scan_result = scan_repository(
        repo,
        trust_git=trust_git,
        exclude_paths=(facts_path, html_path),
        include_snippets=include_snippets,
    )
    questions = load_questions(questions_csv)

    evaluated = match_questionnaire(questions, scan_result, offline=True)

    # Prepare both payloads in memory before touching disk (A-5, A-6, R5-6)
    payload = scan_result.to_dict(include_snippets=include_snippets, full_manifest=full_manifest)
    payload["disclaimer"] = _JSON_DISCLAIMER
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
    facts_text = _sanitize_utf8_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    facts_bytes = facts_text.encode("utf-8")

    html_content = _sanitize_utf8_text(
        build_html_report(
            scan_result,
            evaluated,
            include_snippets=include_snippets,
            demo_disclaimer=demo_disclaimer,
        )
    )
    html_bytes = html_content.encode("utf-8")

    output_path.mkdir(parents=True, exist_ok=True)
    _atomic_write_pair(output_path, facts_path, facts_bytes, html_path, html_bytes)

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
        "distinct_sdk_packages_count": scan_result.stats.get(
            "distinct_sdk_packages_count",
            len({s.package.lower() for s in scan_result.subprocessors}),
        ),
        "hardcoded_secrets_detected": scan_result.stats.get("hardcoded_secrets_detected", 0),
        "redactions_applied": scan_result.stats["total_redactions_applied"],
        "risk_facts_count": risk_facts_count,
        "total_questions": len(evaluated),
        "pattern_found_count": pattern_found,
        "andon_stop_count": andon,
        "offline_mode": True,
    }


def main(argv: Sequence[str] | None = None) -> int:
    try:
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
            except (FileNotFoundError, ValueError, OSError, csv.Error) as exc:
                print(f"[Aegis-Prep] Error: {exc}", file=sys.stderr)
                return 3
            mode_label = "OFFLINE (git invoked locally)" if args.trust_git else "OFFLINE DETERMINISTIC"
            print(f"[Aegis-Prep] Mode: {mode_label}")
            print(f"[Aegis-Prep] Scanned {summary['files_scanned']} files | Manifest SHA-256: {summary['manifest_sha256'][:16]}...")
            print(
                f"[Aegis-Prep] Extracted {summary['total_facts']} facts | "
                f"{summary['distinct_sdk_packages_count']} distinct known-SDK package(s) "
                f"({summary['subprocessors_count']} manifest entries) | "
                f"{summary['hardcoded_secrets_detected']} hardcoded-credential pattern match(es) | "
                f"{summary['redactions_applied']} value(s) masked in snippet windows"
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
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except OSError:
            pass
        return 0
    except KeyboardInterrupt:
        print("[Aegis-Prep] Interrupted.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"[Aegis-Prep] Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
