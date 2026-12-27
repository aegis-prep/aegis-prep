"""Typed data models for Aegis-Prep scan facts and Jidoka questionnaire results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class Fact:
    """A single deterministically extracted fact tied to file, line range, and SHA-256 hashes."""

    fact_id: str
    domain: str
    control_tags: list[str]
    summary: str
    signal: str  # "positive" | "warning" | "risk" | "info"
    file_path: str
    line_start: int
    line_end: int
    file_sha256: str
    snippet_sha256: str | None
    redacted_snippet: str
    redactions_applied: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self, *, include_snippets: bool = True) -> dict[str, Any]:
        data = asdict(self)
        if not include_snippets:
            data.pop("redacted_snippet", None)
            data["snippet_sha256"] = None
        return data


@dataclass(slots=True)
class Subprocessor:
    """An externally identified third-party subprocessor inferred from dependency manifests."""

    vendor: str
    category: str
    package: str
    role: str
    file_path: str
    line_number: int
    file_sha256: str

    def to_dict(self, *, include_snippets: bool = True) -> dict[str, Any]:
        data = asdict(self)
        if not include_snippets:
            data.pop("redacted_snippet", None)
        return data


@dataclass(slots=True)
class ScanResult:
    """Complete deterministic extraction output written to scan_facts.json."""

    schema_version: str
    tool: dict[str, Any]
    scanned_at: str
    repository: dict[str, Any]
    file_hashes: dict[str, str]
    subprocessors: list[Subprocessor]
    facts: list[Fact]
    stats: dict[str, Any]

    def to_dict(self, *, include_snippets: bool = True, full_manifest: bool = False) -> dict[str, Any]:
        tool_out = dict(self.tool)
        tool_out.pop("zero_code_retention", None)
        tool_out["source_snippets_embedded"] = bool(include_snippets)
        if full_manifest:
            hashes_out = dict(self.file_hashes)
        else:
            cited_paths = {f.file_path for f in self.facts if f.file_path}
            hashes_out = {p: h for p, h in self.file_hashes.items() if p in cited_paths}
        return {
            "schema_version": self.schema_version,
            "tool": tool_out,
            "scanned_at": self.scanned_at,
            "repository": self.repository,
            "file_hashes": hashes_out,
            "subprocessors": [s.to_dict() for s in self.subprocessors],
            "facts": [f.to_dict(include_snippets=include_snippets) for f in self.facts],
            "stats": self.stats,
        }


@dataclass(slots=True)
class QuestionItem:
    """A buyer security questionnaire item."""

    id: str
    category: str
    question: str


@dataclass(slots=True)
class EvidenceCitation:
    """A verified evidence pointer attached to a questionnaire answer."""

    fact_id: str
    domain: str
    signal: str
    summary: str
    file_path: str
    line_start: int
    line_end: int
    file_sha256: str
    snippet_sha256: str | None
    redacted_snippet: str
    redactions_applied: int = 0

    def to_dict(self, *, include_snippets: bool = True) -> dict[str, Any]:
        data = asdict(self)
        if not include_snippets:
            data.pop("redacted_snippet", None)
            data["snippet_sha256"] = None
        return data


@dataclass(slots=True)
class EvaluatedQuestion:
    """Jidoka evaluation outcome for a single security questionnaire item."""

    id: str
    category: str
    question: str
    status: str  # "PATTERN_FOUND" | "ANDON_STOP"
    matcher_mode: str  # "deterministic_offline"
    matched_rule: str
    answer_draft: str
    andon_reason: str | None = None
    human_action_checklist: list[str] = field(default_factory=list)
    citations: list[EvidenceCitation] = field(default_factory=list)

    def to_dict(self, *, include_snippets: bool = True) -> dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category,
            "question": self.question,
            "status": self.status,
            "review_required": True,
            "matcher_mode": self.matcher_mode,
            "matched_rule": self.matched_rule,
            "answer_draft": self.answer_draft,
            "andon_reason": self.andon_reason,
            "human_action_checklist": self.human_action_checklist,
            "citations": [c.to_dict(include_snippets=include_snippets) for c in self.citations],
        }
