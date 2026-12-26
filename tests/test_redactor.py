"""Unit tests ensuring zero secret leakage in redactor."""

from __future__ import annotations

import pytest

from aegis_prep.redactor import REDACTED_TOKEN, detect_secret_matches, redact_text


@pytest.mark.parametrize(
    ("raw_line", "forbidden_substring"),
    [
        ('OPENAI_KEY = "' + "sk-proj-" + 'abc1234567890XYZ9876543210"', "sk-proj-" + "abc1234567890XYZ9876543210"),
        ('ANTHROPIC_KEY = "' + "sk-ant-" + 'api03-abcdefghijklmnopqrstuvwx"', "sk-ant-" + "api03-abcdefghijklmnopqrstuvwx"),
        ('GOOGLE_KEY = "' + "AIza" + 'SyD-9a8b7c6d5e4f3g2h1i0jklmnopqrstuv"', "AIza" + "SyD-9a8b7c6d5e4f3g2h1i0jklmnopqrstuv"),
        ('AWS_ID = "' + "AKIA" + 'IOSFODNN7EXAMPLE"', "AKIA" + "IOSFODNN7EXAMPLE"),
        ('GH_TOKEN = "' + "ghp_" + '1234567890abcdefghijklmnopqrstuvwxyz"', "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"),
        ('STRIPE = "' + "sk_live_" + '51H7x9y2z3a4b5c6d7e8f9g0h"', "sk_live_" + "51H7x9y2z3a4b5c6d7e8f9g0h"),
        (
            'DB_URL = "postgresql://admin:Sup3rS3cretP@ss@db.internal:5432/prod"',
            "Sup3rS3cretP",
        ),
        (
            'Authorization: Bearer ' + "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ),
        ('jwt_secret = "hardcoded_production_signing_key_99"', "hardcoded_production_signing_key_99"),
        ("DB_PASSWORD=MyPlaintextEnvPassword123", "MyPlaintextEnvPassword123"),
    ],
)
def test_redact_text_masks_all_secret_patterns(raw_line: str, forbidden_substring: str) -> None:
    redacted, count = redact_text(raw_line)
    assert count >= 1
    assert REDACTED_TOKEN in redacted
    assert forbidden_substring not in redacted
    assert detect_secret_matches(raw_line)


def test_redact_multiline_pem_private_key() -> None:
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA7VJTUt9Us8cKjMzEfYyjiWA4R4/M2bS1+fWIcPm1CtZZ\n"
        "-----END RSA PRIVATE KEY-----"
    )
    redacted, count = redact_text(pem)
    assert count >= 1
    assert "MIIEowIBAAKCAQEA7VJTUt9Us8cKjMzEfYyjiWA4R4" not in redacted
    assert REDACTED_TOKEN in redacted


def test_safe_placeholders_not_over_redacted() -> None:
    safe_code = 'api_key = os.environ.get("OPENAI_API_KEY")\npassword = "your_password_here"'
    redacted, count = redact_text(safe_code)
    assert count == 0
    assert redacted == safe_code


@pytest.mark.parametrize(
    "safe_code_line",
    [
        "        openai_api_key=api_key,",
        "        include_tracing_api_key=include_tracing_api_key,",
        "        api_key=self.api_key,",
        "        api_key=self._options.api_key,",
        "    api_key = _resolve_default_codex_api_key(options)",
    ],
)
def test_python_kwarg_and_variable_assignments_not_falsely_flagged(safe_code_line: str) -> None:
    redacted, count = redact_text(safe_code_line)
    assert count == 0
    assert redacted == safe_code_line
    assert detect_secret_matches(safe_code_line) == []


@pytest.mark.parametrize(
    ("raw_line", "forbidden_substring"),
    [
        ('TAVILY_API_KEY = "' + "tvly-dev-" + '1234567890abcdefghij"', "tvly-dev-" + "1234567890abcdefghij"),
        ('GROQ_KEY = "' + "gsk_" + '1234567890abcdefghijklmnop"', "gsk_" + "1234567890abcdefghijklmnop"),
        ('XAI_KEY = "' + "xai-" + '1234567890abcdefghijklmnop"', "xai_"[:3] + "-1234567890abcdefghijklmnop"),
    ],
)
def test_additional_ai_provider_keys_redacted(raw_line: str, forbidden_substring: str) -> None:
    redacted, count = redact_text(raw_line)
    assert count >= 1
    assert REDACTED_TOKEN in redacted
    assert forbidden_substring not in redacted


def test_high_confidence_secret_matches_distinguish_real_keys_from_doc_examples() -> None:
    from aegis_prep.redactor import detect_high_confidence_secret_matches

    assert detect_high_confidence_secret_matches('key = "' + "sk-proj-" + 'abc1234567890XYZ9876543210"')
    assert detect_high_confidence_secret_matches('const x = "' + "AKIA" + 'IOSFODNN7EXAMPLE";')
    assert detect_high_confidence_secret_matches('export LANGCHAIN_API_KEY=replace_with_api_key_value') == []
    assert detect_high_confidence_secret_matches('["an unknown token", "Bearer nobody-token-0123456789"]') == []


def test_aws_presigned_url_security_token_redacted() -> None:
    cred_id = "ASIA" + "IOSFODNN7EXAMPLE"
    url = (
        "https://bucket.s3.amazonaws.com/doc.pdf"
        "?X-Amz-Security-Token=IQoJb3JpZ2luX2VjEC0aCXVzLWVhc3QtMSJHMEUCIQDummyTokenValue1234567890"
        f"&X-Amz-Credential={cred_id}%2F20240630"
        "&X-Amz-Signature=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    )
    redacted, count = redact_text(url)
    assert count >= 3
    assert "IQoJb3JpZ2luX2VjEC0aCXVzLWVhc3QtMSJHMEUCIQDummyTokenValue1234567890" not in redacted
    assert cred_id not in redacted
    assert "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789" not in redacted
    assert REDACTED_TOKEN in redacted
