"""Unit tests for Jidoka Rubric Matcher and strict ANDON_STOP enforcement."""

from __future__ import annotations

from pathlib import Path

from aegis_prep.extractor import scan_repository
from aegis_prep.matcher import load_questions, match_questionnaire
from aegis_prep.models import QuestionItem

FIXTURE_REPO = Path(__file__).resolve().parent.parent / "fixtures" / "sample_ai_saas"
FIXTURE_CSV = Path(__file__).resolve().parent.parent / "fixtures" / "buyer_questionnaire.csv"


def test_missing_evidence_always_triggers_andon_stop(tmp_path: Path) -> None:
    """An empty / minimal repository MUST NEVER produce VERIFIED for unbacked controls."""
    (tmp_path / "README.md").write_text("# Empty repo\n", encoding="utf-8")
    scan = scan_repository(tmp_path)
    questions = load_questions(None)  # Built-in 30 CAIQ+AI questions
    assert len(questions) == 30

    evaluated = match_questionnaire(questions, scan, offline=True)
    assert len(evaluated) == 30
    for item in evaluated:
        assert item.status == "ANDON_STOP", f"{item.id} falsely verified on empty repo!"
        assert item.answer_draft.startswith("[HUMAN ACTION REQUIRED]")


def test_fixture_repo_mixed_verified_and_andon_stop() -> None:
    scan = scan_repository(FIXTURE_REPO)
    questions = load_questions(FIXTURE_CSV)
    evaluated = match_questionnaire(questions, scan, offline=True)
    by_id = {q.id: q for q in evaluated}

    # Controls with concrete deterministic evidence -> VERIFIED with citations
    for expected_verified in (
        "AI-01",
        "AI-02",
        "AI-03",
        "MCP-01",
        "MCP-02",
        "MCP-03",
        "DSP-01",
        "DSP-02",
        "DSP-03",
        "DSP-04",
        "INF-01",
        "INF-02",
        "IAM-01",
        "LOG-01",
    ):
        assert by_id[expected_verified].status == "VERIFIED", f"Expected {expected_verified} to be VERIFIED"
        assert len(by_id[expected_verified].citations) >= 1

    # AI-04 MUST trigger ANDON_STOP because app/legacy_debug.py has a hardcoded synthetic secret
    assert by_id["AI-04"].status == "ANDON_STOP"
    assert by_id["AI-04"].answer_draft.startswith("[HUMAN ACTION REQUIRED]")
    assert any(c.file_path == "app/legacy_debug.py" for c in by_id["AI-04"].citations)

    # Human-attestation / unimplemented controls MUST trigger ANDON_STOP
    for expected_andon in ("AI-05", "MCP-04", "IAM-02", "GOV-01"):
        assert by_id[expected_andon].status == "ANDON_STOP", f"Expected {expected_andon} to be ANDON_STOP"
        assert by_id[expected_andon].answer_draft.startswith("[HUMAN ACTION REQUIRED]")


def test_compound_question_stops_when_one_control_missing(tmp_path: Path) -> None:
    """If a question asks for BOTH JWT and RBAC, having only JWT must NOT verify it."""
    (tmp_path / "auth.py").write_text(
        "import jwt\ndef verify(t):\n    return jwt.decode(t, 'k', algorithms=['HS256'])\n",
        encoding="utf-8",
    )
    scan = scan_repository(tmp_path)
    q = QuestionItem(
        id="IAM-COMPOUND",
        category="IAM",
        question="Does the API enforce JWT authentication and Role-Based Access Control (RBAC)?",
    )
    res = match_questionnaire([q], scan, offline=True)[0]
    assert res.status == "ANDON_STOP"
    assert "[HUMAN ACTION REQUIRED]" in res.answer_draft


def test_single_column_question_csv_supported(tmp_path: Path) -> None:
    csv_file = tmp_path / "simple.csv"
    csv_file.write_text(
        "Question\nDoes the container run as a non-root user?\nDo you have SOC 2 Type II?\n",
        encoding="utf-8",
    )
    loaded = load_questions(csv_file)
    assert len(loaded) == 2
    assert loaded[0].id == "Q-001"
    assert loaded[1].id == "Q-002"


def test_test_and_example_files_never_earn_verified_verdict(tmp_path: Path) -> None:
    """Evidence residing solely in tests/ or examples/ MUST NOT earn VERIFIED for production controls."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.py").write_text("def hello():\n    return 'hi'\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_llm.py").write_text(
        "from openai import AzureOpenAI\n"
        "from mcp.types import ToolAnnotations\n"
        "c = AzureOpenAI()\n"
        "t = ToolAnnotations(readOnlyHint=True, destructiveHint=False)\n",
        encoding="utf-8",
    )
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "Dockerfile").write_text(
        "FROM python:3.12-slim\nUSER nonroot\n",
        encoding="utf-8",
    )

    scan = scan_repository(tmp_path)
    questions = load_questions(None)
    by_id = {q.id: q for q in match_questionnaire(questions, scan, offline=True)}

    for qid in ("AI-01", "AI-02", "MCP-01", "MCP-02", "INF-01", "INF-02"):
        assert by_id[qid].status == "ANDON_STOP", f"{qid} falsely VERIFIED from tests/examples!"


def test_verified_answer_draft_deduplicates_repeated_fact_summaries(tmp_path: Path) -> None:
    """Proposed CISO response must be concise and deduplicated rather than concatenating raw ast-summary lines."""
    for svc in ("svc_a", "svc_b", "svc_c", "svc_d"):
        d = tmp_path / svc
        d.mkdir()
        (d / "Dockerfile").write_text(
            "FROM python:3.12-slim\nUSER 1000:1000\n",
            encoding="utf-8",
        )

    scan = scan_repository(tmp_path)
    q = QuestionItem(
        id="INF-01",
        category="Infrastructure & Containers",
        question="Do production containers execute as a non-root OS user inside the Dockerfile?",
    )
    res = match_questionnaire([q], scan, offline=True)[0]
    assert res.status == "VERIFIED"
    # Must NOT repeat the raw per-fact summary sentence multiple times
    assert res.answer_draft.count("Container executes as non-root OS user") == 0
    assert "Verified at " in res.answer_draft
    assert "1000:1000" in res.answer_draft
    assert "4 Dockerfile" in res.answer_draft
    assert len(res.answer_draft) < 420


def test_mixed_commercial_and_enterprise_llm_routing_triggers_andon_stop(tmp_path: Path) -> None:
    """Having an optional Bedrock branch alongside direct commercial ChatOpenAI MUST halt AI-01 and AI-02."""
    (tmp_path / "router.py").write_text(
        "from langchain_openai import ChatOpenAI\n"
        "from langchain_aws import ChatBedrock\n"
        "def get_llm(provider):\n"
        "    if provider == 'bedrock':\n"
        "        return ChatBedrock(model_id='anthropic.claude-3')\n"
        "    return ChatOpenAI(model='gpt-4o')\n",
        encoding="utf-8",
    )
    scan = scan_repository(tmp_path)
    by_id = {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}
    assert by_id["AI-01"].status == "ANDON_STOP"
    assert by_id["AI-02"].status == "ANDON_STOP"


def test_insecure_jwt_verification_triggers_andon_stop(tmp_path: Path) -> None:
    (tmp_path / "auth.py").write_text(
        "import jwt\n"
        "def verify(t):\n"
        '    return jwt.decode(t, options={"verify_signature": False})\n',
        encoding="utf-8",
    )
    scan = scan_repository(tmp_path)
    by_id = {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}
    assert by_id["IAM-01"].status == "ANDON_STOP"


def test_gemini_request_uses_header_not_query_param(monkeypatch, tmp_path: Path) -> None:
    from aegis_prep.matcher import _call_gemini_facts_only

    captured: dict[str, object] = {}

    class _FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self) -> bytes:
            return b'{"candidates":[{"content":{"parts":[{"text":"{}"}]}}]}'

    def _fake_urlopen(req, timeout=30):
        captured["url"] = req.full_url
        captured["headers"] = {k.lower(): v for k, v in req.header_items()}
        return _FakeResp()

    monkeypatch.setattr("urllib.request.urlopen", _fake_urlopen)
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    scan = scan_repository(tmp_path)
    _call_gemini_facts_only([], scan, api_key="test_header_key_value", model="gemini-2.5-flash")

    assert "?key=" not in str(captured["url"])
    assert "test_header_key_value" not in str(captured["url"])
    assert captured["headers"].get("x-goog-api-key") == "test_header_key_value"
