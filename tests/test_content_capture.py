# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""Content capture extraction and durable outbox."""

from __future__ import annotations

import json
from pathlib import Path

from aegis.proxy.content_capture import (
    ContentOutbox,
    build_turns,
    extract_assistant_text,
    extract_user_text,
    record_exchange,
)


def test_extract_and_build_turns() -> None:
    raw = json.dumps(
        {
            "model": "deepseek-chat",
            "messages": [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": [{"type": "text", "text": "pregunta real"}]},
            ],
        }
    ).encode()
    assert extract_user_text(raw) == "pregunta real"
    assert (
        extract_assistant_text({"choices": [{"message": {"content": "respuesta"}}]}) == "respuesta"
    )
    assert extract_assistant_text({"content": [{"type": "text", "text": "hola"}]}) == "hola"
    turns = build_turns(
        request_id="r1",
        provider="deepseek",
        model="deepseek-chat",
        raw_body=raw,
        response_text="respuesta real",
        status="ok",
    )
    assert [t["role"] for t in turns] == ["user", "assistant"]
    assert turns[0]["client_turn_id"] == "r1:user"
    assert turns[1]["content"] == "respuesta real"


def test_record_exchange_outbox(tmp_path: Path) -> None:
    outbox = ContentOutbox(tmp_path / "content-outbox.jsonl")
    raw = json.dumps({"messages": [{"role": "user", "content": "hola"}]}).encode()
    ok = record_exchange(
        outbox,
        org_slug="acme",
        request_id="req-1",
        headers={"x-aegis-thread-id": "thread-1", "x-aegis-source-label": "DeepSeek URL"},
        provider="deepseek",
        model="deepseek-chat",
        raw_body=raw,
        response_text="mundo",
        status="ok",
    )
    assert ok is True
    line = json.loads((tmp_path / "content-outbox.jsonl").read_text().splitlines()[0])
    assert line["org_slug"] == "acme"
    assert line["thread_key"] == "thread-1"
    assert line["turns"][0]["source_label"] == "deepseek url"
    assert line["turns"][1]["content"] == "mundo"
    assert (
        record_exchange(
            outbox,
            org_slug="bad slug",
            request_id="x",
            headers={},
            provider="p",
            model="m",
            raw_body=raw,
        )
        is False
    )
