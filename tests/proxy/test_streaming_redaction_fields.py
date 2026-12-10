# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""Adversarial field coverage and bounds for governed SSE redaction."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

import pytest

from aegis.core.streaming_deidentifier import StreamingDeidentificationError
from aegis.proxy.stream_fields import SseRedactorSet
from aegis.proxy.streaming import BoundedStreamProxy, StreamEvidenceSummary

SECRET = "123-45-6789"


async def _commit(_summary: StreamEvidenceSummary) -> None:
    return None


def _openai_delta(field: str, value: str = SECRET) -> dict[str, Any]:
    if field == "tool_calls":
        delta: dict[str, Any] = {
            "tool_calls": [{"index": 0, "function": {"name": "lookup", "arguments": value}}]
        }
    elif field == "function_call":
        delta = {"function_call": {"name": "lookup", "arguments": value}}
    else:
        delta = {field: value}
    return {"choices": [{"index": 0, "delta": delta}]}


def _anthropic_delta(field: str, value: str = SECRET) -> dict[str, Any]:
    if field == "text":
        delta: dict[str, Any] = {"type": "text_delta", "text": value}
    else:
        delta = {"type": field, field: value}
    return {"type": "content_block_delta", "index": 0, "delta": delta}


async def _run_events(
    events: list[tuple[bytes, Any]], *, protocol: str = "openai", max_channels: int = 32
) -> tuple[bytes, StreamEvidenceSummary]:
    async def upstream() -> AsyncIterator[tuple[bytes, Any]]:
        for raw, parsed in events:
            yield raw, parsed
        yield b"data: [DONE]\n\n", {}

    proxy = BoundedStreamProxy(
        upstream(),
        terminal_commit=_commit,
        max_response_bytes=1_000_000,
        max_duration_seconds=5,
        max_event_bytes=100_000,
        queue_max_items=100,
        queue_max_bytes=1_000_000,
        preview_bytes=0,
        enable_phi=True,
        enable_pci=True,
        protocol=protocol,  # type: ignore[arg-type]
    )
    proxy._redactors = SseRedactorSet(
        proxy._redactors.engine,
        window_chars=proxy._redactors.window_chars,
        enable_phi=True,
        enable_pci=True,
        max_channels=max_channels,
    )
    chunks: list[bytes] = []
    async for chunk in proxy:
        chunks.append(chunk)
    summary = proxy._frozen_summary
    assert summary is not None
    return b"".join(chunks), summary


def _json_data(chunk: bytes) -> dict[str, Any]:
    line = next(line for line in chunk.decode().splitlines() if line.startswith("data: {"))
    return json.loads(line.removeprefix("data: "))


@pytest.mark.parametrize(
    "field",
    ["content", "tool_calls", "function_call", "reasoning", "reasoning_content", "thinking"],
)
@pytest.mark.asyncio
async def test_every_openai_text_channel_is_redacted(field: str) -> None:
    payload = _openai_delta(field)
    raw = f"data: {json.dumps(payload)}\n\n".encode()
    output, summary = await _run_events([(raw, payload)])

    assert SECRET.encode() not in output
    assert b"REDACTED:SSN" in output
    assert summary.redaction_hits["SSN"] == 1


@pytest.mark.parametrize("field", ["text", "partial_json", "thinking"])
@pytest.mark.asyncio
async def test_every_anthropic_text_channel_is_redacted(field: str) -> None:
    payload = _anthropic_delta(field)
    raw = f"event: content_block_delta\ndata: {json.dumps(payload)}\n\n".encode()
    output, summary = await _run_events([(raw, payload)], protocol="anthropic")

    assert SECRET.encode() not in output
    assert b"REDACTED:SSN" in output
    assert summary.redaction_hits["SSN"] == 1


@pytest.mark.asyncio
async def test_legacy_completion_text_is_redacted() -> None:
    payload = {"choices": [{"index": 0, "text": SECRET}]}
    raw = f"data: {json.dumps(payload)}\n\n".encode()
    output, summary = await _run_events([(raw, payload)])

    assert SECRET.encode() not in output
    assert b"REDACTED:SSN" in output
    assert summary.redaction_hits["SSN"] == 1


@pytest.mark.asyncio
async def test_tool_arguments_redact_at_every_byte_boundary() -> None:
    events: list[tuple[bytes, Any]] = []
    for character in SECRET:
        payload = _openai_delta("tool_calls", character)
        events.append((f"data: {json.dumps(payload)}\n\n".encode(), payload))
    output, summary = await _run_events(events)

    assert SECRET.encode() not in output
    assert b"REDACTED:SSN" in output
    assert summary.redaction_hits["SSN"] == 1


@pytest.mark.asyncio
async def test_zero_width_and_homoglyph_obfuscation_are_detected_without_rewriting_benign_text() -> (
    None
):
    events: list[tuple[bytes, Any]] = []
    for character in "123-\u200b45-6789":
        payload = _openai_delta("content", character)
        events.append((f"data: {json.dumps(payload)}\n\n".encode(), payload))
    benign = _openai_delta("content", " Hola, mundo 🌐 and a zero-width \u200b character")
    events.append((f"data: {json.dumps(benign)}\n\n".encode(), benign))
    output, summary = await _run_events(events)

    assert b"REDACTED:SSN" in output
    assert b"123-" not in output
    payloads = [
        json.loads(line[6:]) for line in output.decode().splitlines() if line.startswith("data: {")
    ]
    final_content = payloads[-1]["choices"][0]["delta"]["content"]
    assert final_content.startswith("[REDACTED:SSN]")
    assert final_content.endswith(" Hola, mundo 🌐 and a zero-width \u200b character")
    assert summary.redaction_hits["SSN"] == 1


@pytest.mark.asyncio
async def test_interleaved_channels_have_independent_holdback_and_combined_stats() -> None:
    first = _openai_delta("content", "123-")
    tool = _openai_delta("tool_calls", "123-")
    second_content = _openai_delta("content", "45-6789")
    second_tool = _openai_delta("tool_calls", "45-6789")
    events = [
        (json.dumps(first).encode(), first),
        (json.dumps(tool).encode(), tool),
        (json.dumps(second_content).encode(), second_content),
        (json.dumps(second_tool).encode(), second_tool),
    ]
    output, summary = await _run_events(events)

    assert output.count(b"REDACTED:SSN") == 2
    assert summary.redaction_hits["SSN"] == 2


@pytest.mark.asyncio
async def test_completion_flushes_every_pending_channel() -> None:
    content = _openai_delta("content", SECRET)
    tool = _openai_delta("tool_calls", SECRET)
    events = [(json.dumps(content).encode(), content), (json.dumps(tool).encode(), tool)]
    output, summary = await _run_events(events)

    assert output.count(b"REDACTED:SSN") == 2
    assert summary.redaction_hits["SSN"] == 2


def test_channel_count_and_retained_byte_ceiling_are_explicitly_bounded() -> None:
    redactors = SseRedactorSet("grammar_frontier", window_chars=128, max_channels=2)
    redactors.feed("content", "123-")
    redactors.feed("arguments:0", "45-")
    with pytest.raises(StreamingDeidentificationError, match="channel budget"):
        redactors.feed("thinking", "67-")

    assert redactors.retained_chars <= 2 * 128
    assert redactors.window_chars == 2 * (128 + 28)
