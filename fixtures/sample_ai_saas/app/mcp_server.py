"""MCP (Model Context Protocol) tool definitions with explicit boundary annotations."""

from __future__ import annotations

MCP_TOOLS = [
    {
        "name": "search_knowledge_base",
        "description": "Search tenant-scoped internal documentation (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "maxLength": 500},
                "tenant_id": {"type": "string"},
            },
            "required": ["query", "tenant_id"],
            "additionalProperties": False,
        },
        "readOnlyHint": True,
        "destructiveHint": False,
    },
    {
        "name": "create_support_ticket",
        "description": "Create a draft support ticket for operator review.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string", "maxLength": 200},
                "summary": {"type": "string", "maxLength": 2000},
            },
            "required": ["title", "summary"],
            "additionalProperties": False,
        },
        "readOnlyHint": False,
        "destructiveHint": False,
    },
]
