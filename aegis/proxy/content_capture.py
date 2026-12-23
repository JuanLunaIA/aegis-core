# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""Opt-in automatic content capture for the Aegis gateway.

When ``AEGIS_CONTENT_CAPTURE_ENABLED`` is true and Cloud metering is configured,
committed (and rejected/failed) exchanges are appended to a durable JSONL
outbox and posted over the internal HMAC channel to
``/v1/internal/content/ingest``.  Secrets are stripped server-side by the vault;
the outbox never contains credentials or provider keys.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Any

import httpx

from aegis.proxy.metering import _SLUG_RE, _TIMEOUT, DEFAULT_MAX_SPOOL_BYTES, cloud_config, sign

logger = logging.getLogger(__name__)
_CONTENT_PATH = "/v1/internal/content/ingest"
_MAX_CONTENT = 1_500_000
_VALID_SOURCE_TYPES = {"gateway", "sdk", "api_key_url"}
_VALID_STATUS = {"ok", "blocked_policy", "blocked_provider", "failed_not_sent", "interrupted"}


def content_capture_enabled() -> bool:
    return os.environ.get("AEGIS_CONTENT_CAPTURE_ENABLED", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def _content_text(value: object) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        parts: list[str] = []
        for item in value:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        return "\n".join(parts)
    if isinstance(value, dict) and isinstance(value.get("text"), str):
        return value["text"]
    return ""


def extract_user_text(raw_body: bytes) -> str:
    try:
        body = json.loads(raw_body.decode("utf-8", "replace"))
    except (ValueError, AttributeError):
        return ""
    if not isinstance(body, dict):
        return ""
    messages = body.get("messages")
    if not isinstance(messages, list):
        if isinstance(body.get("prompt"), str):
            return body["prompt"][:_MAX_CONTENT]
        return ""
    user_text = ""
    for item in messages:
        if isinstance(item, dict) and item.get("role") == "user":
            text = _content_text(item.get("content"))
            if text:
                user_text = text
    return user_text[:_MAX_CONTENT]


def extract_assistant_text(value: object) -> str:
    if isinstance(value, bytes):
        try:
            value = json.loads(value.decode("utf-8", "replace"))
        except ValueError:
            return value.decode("utf-8", "replace")[:_MAX_CONTENT]
    if not isinstance(value, dict):
        return _content_text(value)[:_MAX_CONTENT]
    if isinstance(value.get("error"), dict):
        return str(value["error"].get("message") or value["error"])[:_MAX_CONTENT]
    if isinstance(value.get("detail"), str):
        return value["detail"][:_MAX_CONTENT]
    choices = value.get("choices")
    if isinstance(choices, list) and choices:
        choice = choices[0] if isinstance(choices[0], dict) else {}
        message = choice.get("message") if isinstance(choice, dict) else None
        if isinstance(message, dict):
            return (
                _content_text(message.get("content"))[:_MAX_CONTENT]
                or _content_text(message.get("text"))[:_MAX_CONTENT]
            )
        if isinstance(choice, dict) and "text" in choice:
            return _content_text(choice.get("text"))[:_MAX_CONTENT]
    content = value.get("content")
    if content is not None:
        return _content_text(content)[:_MAX_CONTENT]
    return ""


def build_turns(
    *,
    request_id: str,
    provider: str,
    model: str,
    raw_body: bytes,
    response_text: str = "",
    status: str = "ok",
    error: str | None = None,
    occurred_at: str | None = None,
    source_type: str = "gateway",
    source_label: str = "gateway",
) -> list[dict[str, Any]]:
    user_text = extract_user_text(raw_body)
    if not user_text:
        return []
    when = occurred_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    clean_status = status if status in _VALID_STATUS else "failed_not_sent"
    meta = {"gateway": True, "model": model}
    turns = [
        {
            "client_turn_id": f"{request_id}:user"[:160],
            "role": "user",
            "content": user_text,
            "source_type": source_type if source_type in _VALID_SOURCE_TYPES else "gateway",
            "source_label": (source_label or "gateway")[:80].lower(),
            "provider": (provider or "unknown")[:80],
            "model": (model or "unknown")[:120],
            "occurred_at": when,
            "status": clean_status,
            "capture_completeness": "complete",
            "error_message": error[:4000] if error else None,
            "metadata": meta,
        }
    ]
    if response_text:
        turns.append(
            {
                "client_turn_id": f"{request_id}:assistant"[:160],
                "role": "assistant",
                "content": response_text[:_MAX_CONTENT],
                "source_type": turns[0]["source_type"],
                "source_label": turns[0]["source_label"],
                "provider": turns[0]["provider"],
                "model": turns[0]["model"],
                "occurred_at": when,
                "status": clean_status,
                "capture_completeness": "complete",
                "error_message": error[:4000] if error else None,
                "metadata": meta,
            }
        )
    return turns


class ContentOutbox:
    """Durable content-capture outbox; retries idempotently via client_turn_id."""

    def __init__(
        self,
        path: Path,
        *,
        egress_guard: Any = None,
        transport: httpx.AsyncBaseTransport | None = None,
        max_spool_bytes: int = DEFAULT_MAX_SPOOL_BYTES,
    ) -> None:
        self.path = path
        self.rejected_path = path.with_name(path.name + ".rejected")
        self._egress_guard = egress_guard
        self._transport = transport
        self._max_bytes = max_spool_bytes
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)
        self._spool_bytes = self._measure()

    def _measure(self) -> int:
        files = [self.path, *self._segments()]
        return sum(f.stat().st_size for f in files if f.exists())

    def record(
        self, org_slug: str, thread_key: str, title: str, turns: list[dict[str, Any]]
    ) -> bool:
        if not _SLUG_RE.fullmatch(org_slug or "") or not turns:
            return False
        event = {
            "org_slug": org_slug,
            "thread_key": thread_key[:160],
            "title": title[:300],
            "turns": turns,
        }
        data = json.dumps(event, separators=(",", ":"), ensure_ascii=False) + "\n"
        with self._lock:
            if self._spool_bytes + len(data.encode()) > self._max_bytes:
                logger.error("content capture spool full; dropping event")
                return False
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(data)
                handle.flush()
            self._spool_bytes += len(data.encode())
        return True

    def _rotate(self) -> None:
        segment = self.path.with_name(f"{self.path.name}.{time.time_ns()}.sending")
        with self._lock:
            if not (self.path.exists() and self.path.stat().st_size > 0):
                return
            os.replace(self.path, segment)
        with segment.open("rb") as handle:
            os.fsync(handle.fileno())

    def _segments(self) -> list[Path]:
        return sorted(self.path.parent.glob(f"{self.path.name}.*.sending"))

    async def flush_once(self) -> int:
        cfg = cloud_config()
        if cfg is None:
            return 0
        base_url, secret = cfg
        if self._egress_guard is not None and not self._egress_guard.is_allowed(base_url):
            return 0
        await asyncio.to_thread(self._rotate)
        accepted = 0
        async with httpx.AsyncClient(
            timeout=_TIMEOUT, transport=self._transport, follow_redirects=False
        ) as client:
            for segment in self._segments():
                lines = segment.read_text(encoding="utf-8").splitlines()
                remaining: list[str] = []
                for line in lines:
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    body = json.dumps(event, separators=(",", ":")).encode()
                    timestamp = str(int(time.time()))
                    nonce = secrets.token_hex(16)
                    headers = {
                        "content-type": "application/json",
                        "x-aegis-timestamp": timestamp,
                        "x-aegis-nonce": nonce,
                        "x-aegis-signature": sign(
                            secret,
                            timestamp=timestamp,
                            nonce=nonce,
                            method="POST",
                            path=_CONTENT_PATH,
                            body=body,
                        ),
                    }
                    try:
                        resp = await client.post(
                            f"{base_url}{_CONTENT_PATH}", content=body, headers=headers
                        )
                    except httpx.HTTPError:
                        remaining.append(line)
                        continue
                    if resp.status_code < 300:
                        accepted += 1
                    elif resp.status_code in (401, 409, 429) or resp.status_code >= 500:
                        remaining.append(line)
                    else:
                        with self.rejected_path.open("a", encoding="utf-8") as rejected:
                            rejected.write(line + "\n")
                await asyncio.to_thread(self._settle, segment, remaining)
        await asyncio.to_thread(self._remeasure)
        return accepted

    def _settle(self, segment: Path, remaining: list[str]) -> None:
        if not remaining:
            segment.unlink(missing_ok=True)
            return
        tmp = segment.with_name(segment.name + ".tmp")
        with tmp.open("w", encoding="utf-8") as handle:
            handle.write("\n".join(remaining) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, segment)

    def _remeasure(self) -> None:
        with self._lock:
            self._spool_bytes = self._measure()

    async def run(self, interval_seconds: float = 5.0) -> None:
        while True:
            try:
                await self.flush_once()
            except Exception:  # noqa: BLE001
                logger.exception("content capture flush failed")
            await asyncio.sleep(interval_seconds)


def record_exchange(
    outbox: ContentOutbox,
    *,
    org_slug: str,
    request_id: str,
    headers: dict[str, str],
    provider: str,
    model: str,
    raw_body: bytes,
    response: object = None,
    response_text: str = "",
    status: str = "ok",
    error: str | None = None,
) -> bool:
    h = {str(k).lower(): str(v) for k, v in headers.items()}
    thread_key = (
        h.get("x-aegis-thread-id", "").strip()
        or h.get("x-aegis-session-id", "").strip()
        or h.get("x-session-id", "").strip()
        or f"{org_slug}:{request_id}"
    )
    source_type = h.get("x-aegis-source-type", "gateway").strip().lower() or "gateway"
    source_label = h.get("x-aegis-source-label", "gateway").strip().lower() or "gateway"
    assistant = response_text or extract_assistant_text(response)
    turns = build_turns(
        request_id=request_id,
        provider=provider,
        model=model,
        raw_body=raw_body,
        response_text=assistant,
        status=status,
        error=error,
        source_type=source_type,
        source_label=source_label,
    )
    return outbox.record(org_slug, thread_key, "Gateway — " + (provider or "model"), turns)
