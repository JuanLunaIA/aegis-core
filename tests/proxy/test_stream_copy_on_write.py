# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""SSE transformation copies edited branches, never the whole event."""

from __future__ import annotations

from aegis.proxy.streaming import _copy_anthropic_event, _copy_openai_event


def test_openai_copy_is_selective_and_does_not_mutate_input() -> None:
    parsed = {
        "id": "evt-1",
        "choices": [
            {
                "index": 0,
                "delta": {
                    "content": "safe",
                    "function_call": {"name": "lookup", "arguments": "{}"},
                    "tool_calls": [{"index": 0, "function": {"name": "lookup", "arguments": "{}"}}],
                },
            }
        ],
        "usage": {"completion_tokens": 1},
        "provider_meta": {"opaque": object()},
    }
    cloned = _copy_openai_event(parsed)

    assert cloned is not parsed
    assert cloned["choices"] is not parsed["choices"]
    delta = cloned["choices"][0]["delta"]
    original_delta = parsed["choices"][0]["delta"]
    assert delta is not original_delta
    assert delta["function_call"] is not original_delta["function_call"]
    assert delta["tool_calls"] is not original_delta["tool_calls"]
    assert delta["tool_calls"][0]["function"] is not original_delta["tool_calls"][0]["function"]
    assert cloned["usage"] is parsed["usage"]
    assert cloned["provider_meta"] is parsed["provider_meta"]

    delta["content"] = "changed"
    delta["function_call"]["arguments"] = "changed"
    delta["tool_calls"][0]["function"]["arguments"] = "changed"
    assert original_delta["content"] == "safe"
    assert original_delta["function_call"]["arguments"] == "{}"
    assert original_delta["tool_calls"][0]["function"]["arguments"] == "{}"


def test_anthropic_copy_is_selective_and_does_not_mutate_input() -> None:
    parsed = {
        "type": "content_block_delta",
        "index": 0,
        "delta": {"type": "text_delta", "text": "safe"},
        "content_block": {"type": "text", "text": "safe"},
        "usage": {"output_tokens": 1},
        "provider_meta": {"opaque": object()},
    }
    cloned = _copy_anthropic_event(parsed)

    assert cloned is not parsed
    assert cloned["delta"] is not parsed["delta"]
    assert cloned["content_block"] is not parsed["content_block"]
    assert cloned["usage"] is parsed["usage"]
    assert cloned["provider_meta"] is parsed["provider_meta"]

    cloned["delta"]["text"] = "changed"
    cloned["content_block"]["text"] = "changed"
    assert parsed["delta"]["text"] == "safe"
    assert parsed["content_block"]["text"] == "safe"
