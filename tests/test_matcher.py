"""Unit tests for Jidoka Rubric Matcher and strict ANDON_STOP enforcement."""

from __future__ import annotations

from pathlib import Path

from aegis_prep.extractor import scan_repository
from aegis_prep.matcher import load_questions, match_questionnaire
from aegis_prep.models import QuestionItem

FIXTURE_REPO = Path(__file__).resolve().parent.parent / "fixtures" / "sample_ai_saas"
FIXTURE_CSV = Path(__file__).resolve().parent.parent / "fixtures" / "buyer_questionnaire.csv"


def test_missing_evidence_always_triggers_andon_stop(tmp_path: Path) -> None:
    """An empty / minimal repository MUST NEVER produce PATTERN_FOUND for unbacked controls."""
    (tmp_path / "README.md").write_text("# Empty repo\n", encoding="utf-8")
    scan = scan_repository(tmp_path)
    questions = load_questions(None)  # Built-in 30-question AI/SaaS starter baseline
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

    # Controls with concrete deterministic evidence -> matched with citations
    for expected_verified in (
        "AP-03",
        "AP-07",
        "AP-08",
        "AP-11",
        "AP-12",
        "AP-13",
        "AP-14",
        "AP-17",
        "AP-18",
        "AP-21",
        "AP-25",
    ):
        assert by_id[expected_verified].status == "PATTERN_FOUND", f"Expected {expected_verified} to be PATTERN_FOUND"
        assert len(by_id[expected_verified].citations) >= 1

    # AP-09 (absence of dangerous execution) ALWAYS halts for human review (D8), attaching reference fact
    assert by_id["AP-09"].status == "ANDON_STOP"
    assert len(by_id["AP-09"].citations) >= 1

    # AP-01 (retention/training is contractual) and AP-02 (mixed direct + cloud AI SDKs) MUST trigger ANDON_STOP
    assert by_id["AP-01"].status == "ANDON_STOP"
    assert len(by_id["AP-01"].citations) >= 1
    assert by_id["AP-02"].status == "ANDON_STOP"
    assert len(by_id["AP-02"].citations) >= 1

    # AP-04 MUST trigger ANDON_STOP because app/legacy_debug.py has a hardcoded synthetic secret
    assert by_id["AP-04"].status == "ANDON_STOP"
    assert by_id["AP-04"].answer_draft.startswith("[HUMAN ACTION REQUIRED]")
    assert any(c.file_path == "app/legacy_debug.py" for c in by_id["AP-04"].citations)

    # Human-attestation / unimplemented controls MUST trigger ANDON_STOP
    for expected_andon in ("AP-06", "AP-10", "AP-23", "AP-28"):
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
    """Evidence residing solely in tests/ or examples/ MUST NOT earn PATTERN_FOUND for production controls."""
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

    for qid in ("AP-01", "AP-02", "AP-07", "AP-08", "AP-17", "AP-18"):
        assert by_id[qid].status == "ANDON_STOP", f"{qid} falsely matched from tests/examples!"


def test_verified_answer_draft_deduplicates_repeated_fact_summaries(tmp_path: Path) -> None:
    """Draft response must be concise and deduplicated rather than concatenating raw ast-summary lines."""
    for svc in ("svc_a", "svc_b", "svc_c", "svc_d"):
        d = tmp_path / svc
        d.mkdir()
        (d / "Dockerfile").write_text(
            "FROM python:3.12-slim\nUSER 1000:1000\n",
            encoding="utf-8",
        )

    scan = scan_repository(tmp_path)
    q = QuestionItem(
        id="AP-17",
        category="Infrastructure & Containers",
        question="Do production containers execute as a non-root OS user inside the Dockerfile?",
    )
    res = match_questionnaire([q], scan, offline=True)[0]
    assert res.status == "PATTERN_FOUND"
    # Must NOT repeat the raw per-fact summary sentence multiple times
    assert res.answer_draft.count("Container executes as non-root OS user") == 0
    assert "Pattern at " in res.answer_draft
    assert "1000:1000" in res.answer_draft
    assert "4 Dockerfile" in res.answer_draft
    assert len(res.answer_draft) < 420


def test_mixed_commercial_and_enterprise_llm_routing_triggers_andon_stop(tmp_path: Path) -> None:
    """Having an optional Bedrock branch alongside direct commercial ChatOpenAI MUST halt AP-01 and AP-02."""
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
    assert by_id["AP-01"].status == "ANDON_STOP"
    assert by_id["AP-02"].status == "ANDON_STOP"


def test_insecure_jwt_verification_triggers_andon_stop(tmp_path: Path) -> None:
    (tmp_path / "auth.py").write_text(
        "import jwt\n"
        "def verify(t):\n"
        '    return jwt.decode(t, options={"verify_signature": False})\n',
        encoding="utf-8",
    )
    scan = scan_repository(tmp_path)
    by_id = {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}
    assert by_id["AP-21"].status == "ANDON_STOP"


def test_s4_retention_training_question_always_andon_stop_with_reference_facts() -> None:
    """S4: LLM retention/training opt-out is contractual/org-level and must always ANDON_STOP with reference facts."""
    scan = scan_repository(FIXTURE_REPO)
    questions = load_questions(FIXTURE_CSV)
    by_id = {q.id: q for q in match_questionnaire(questions, scan, offline=True)}

    ai01 = by_id["AP-01"]
    assert ai01.status == "ANDON_STOP"
    assert ai01.answer_draft.startswith("[HUMAN ACTION REQUIRED]")
    assert "contractual" in (ai01.andon_reason or "").lower() or "organization" in (ai01.andon_reason or "").lower()
    # Must attach store=False / SDK facts as reference evidence
    assert len(ai01.citations) >= 1
    cited_ids = {c.fact_id for c in ai01.citations}
    assert any(
        f.fact_id in cited_ids and "llm_response_storage_disabled" in f.control_tags
        for f in scan.facts
    )


def test_s5_arbitrary_custom_questions_never_verify_even_with_keyword_overlap() -> None:
    """S5 / D3 acceptance test: custom questions with keyword overlap MUST ALL halt as ANDON_STOP."""
    scan = scan_repository(FIXTURE_REPO)
    adversarial_questions = [
        QuestionItem(
            id="CUST-01",
            category="Security Awareness",
            question="Do all employees and contractors complete annual security awareness training?",
        ),
        QuestionItem(
            id="CUST-02",
            category="Network",
            question="Is a web application firewall (WAF) deployed in front of all internet-facing applications?",
        ),
        QuestionItem(
            id="CUST-03",
            category="API Keys",
            question="Are customer API keys subject to key rotation every 90 days?",
        ),
        QuestionItem(
            id="CUST-04",
            category="Vendor Notice",
            question="Do you notify customers at least 30 days before engaging new subprocessors?",
        ),
        QuestionItem(
            id="CUST-05",
            category="AI Training",
            question="Do you use customer data to train your own machine learning models?",
        ),
        # Even using a built-in ID with modified wording MUST halt as ANDON_STOP
        QuestionItem(
            id="AP-17",
            category="Infrastructure & Containers",
            question="Do production containers run as non-root with read-only rootfs and seccomp?",
        ),
    ]

    evaluated = match_questionnaire(adversarial_questions, scan, offline=True)
    for item in evaluated:
        assert item.status == "ANDON_STOP", f"False PATTERN_FOUND on custom question {item.id}: {item.question}"
        assert item.answer_draft.startswith("[HUMAN ACTION REQUIRED]")


def test_s10_starter_baseline_ids_ap01_to_ap30_and_no_caiq() -> None:
    """S10 / D5 acceptance test: built-in 30 questions use AP-01..AP-30 IDs and never claim CAIQ."""
    from aegis_prep import default_questions

    questions = load_questions(None)
    assert len(questions) == 30
    assert [q.id for q in questions] == [f"AP-{i:02d}" for i in range(1, 31)]
    assert "caiq" not in (default_questions.__doc__ or "").lower()
    for q in questions:
        assert "caiq" not in q.question.lower()
        assert "caiq" not in q.category.lower()



