"""LLM client integrations using environment-loaded API keys and cloud AI SDKs."""

from __future__ import annotations

import os
from typing import Any

import boto3
from anthropic import Anthropic
from google import genai
from openai import OpenAI


def build_openai_client() -> OpenAI:
    """Initialize OpenAI client with an environment-loaded API key."""
    return OpenAI(
        api_key=os.environ.get("OPENAI_API_KEY"),
    )


def summarize_with_openai(prompt: str) -> Any:
    """Invoke OpenAI responses API with store=False to disable response storage on this call."""
    client = build_openai_client()
    return client.responses.create(
        model="gpt-4.1-mini",
        input=prompt,
        store=False,
    )


def build_anthropic_client() -> Anthropic:
    """Initialize Anthropic client with an environment-loaded API key."""
    return Anthropic(
        api_key=os.environ.get("ANTHROPIC_API_KEY"),
    )


def build_vertex_client() -> genai.Client:
    """Initialize Google Cloud Vertex AI SDK client."""
    return genai.Client(
        vertexai=True,
        project=os.environ.get("GCP_PROJECT_ID", "acme-prod-ai"),
        location="us-central1",
    )


def build_bedrock_client():
    """Initialize AWS Bedrock runtime SDK client."""
    return boto3.client("bedrock-runtime", region_name="us-east-1")
