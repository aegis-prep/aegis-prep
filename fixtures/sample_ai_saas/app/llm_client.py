"""LLM client integrations with explicit Zero Data Retention and enterprise cloud routing."""

from __future__ import annotations

import os
from typing import Any

import boto3
from anthropic import Anthropic
from google import genai
from openai import OpenAI


def build_openai_client() -> OpenAI:
    """Initialize OpenAI client with Zero Data Retention header and env API key."""
    return OpenAI(
        api_key=os.environ.get("OPENAI_API_KEY"),
        default_headers={"X-OpenAI-ZDR": "true"},
    )


def summarize_with_openai(prompt: str) -> Any:
    """Invoke OpenAI responses API with store=False to opt out of data storage/training."""
    client = build_openai_client()
    return client.responses.create(
        model="gpt-4.1-mini",
        input=prompt,
        store=False,
    )


def build_anthropic_client() -> Anthropic:
    """Initialize Anthropic client with zero-data-retention header."""
    return Anthropic(
        api_key=os.environ.get("ANTHROPIC_API_KEY"),
        default_headers={"anthropic-beta": "zero-data-retention-2025-01-01"},
    )


def build_vertex_client() -> genai.Client:
    """Route Gemini workloads through Google Cloud Vertex AI enterprise governance."""
    return genai.Client(
        vertexai=True,
        project=os.environ.get("GCP_PROJECT_ID", "acme-prod-ai"),
        location="us-central1",
    )


def build_bedrock_client():
    """Route enterprise Claude/Titan workloads through AWS Bedrock."""
    return boto3.client("bedrock-runtime", region_name="us-east-1")
