# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""Independent, explicitly bounded streaming-redaction channels."""

from __future__ import annotations

from collections import Counter

from aegis.core.stream_redactor import StreamRedactor, build_stream_redactor
from aegis.core.streaming_deidentifier import StreamingDeidentificationError


class SseRedactorSet:
    """Own one redactor per logical SSE text channel.

    ``window_chars`` is the worst-case aggregate window reserved by this set,
    not one shared buffer. That makes the memory formula ``4*W + Q + E + P``
    correct when W is the sum of all channel windows. The default single content
    channel retains the historical bound; additional channels are capped.
    """

    def __init__(
        self,
        engine: str,
        *,
        window_chars: int,
        enable_phi: bool = True,
        enable_pci: bool = True,
        max_channels: int = 32,
    ) -> None:
        if max_channels < 1:
            raise ValueError("max_channels must be positive")
        self.engine = engine
        self._channel_window_chars = window_chars
        self._enable_phi = enable_phi
        self._enable_pci = enable_pci
        self._max_channels = max_channels
        self._redactors: dict[str, StreamRedactor] = {}
        self._completed_hits: Counter[str] = Counter()
        self._closed_windows: dict[str, int] = {}
        self._default_window_chars = build_stream_redactor(
            engine,
            window_chars=self._channel_window_chars,
            enable_phi=self._enable_phi,
            enable_pci=self._enable_pci,
        ).window_chars

    @property
    def window_chars(self) -> int:
        """Sum of active channel windows, bounded by ``max_channels``."""

        if not self._redactors and not self._closed_windows:
            return self._default_window_chars
        return sum(self._closed_windows.values()) + sum(
            redactor.window_chars for redactor in self._redactors.values()
        )

    @property
    def retained_chars(self) -> int:
        return sum(redactor.retained_chars for redactor in self._redactors.values())

    @property
    def stats(self) -> dict[str, int]:
        merged: Counter[str] = Counter(self._completed_hits)
        for redactor in self._redactors.values():
            merged.update(redactor.stats.entity_hits)
        return dict(merged)

    def _channel(self, key: str) -> StreamRedactor:
        redactor = self._redactors.get(key)
        if redactor is not None:
            return redactor
        if len(self._redactors) >= self._max_channels:
            raise StreamingDeidentificationError("stream privacy channel budget exceeded")
        redactor = build_stream_redactor(
            self.engine,
            window_chars=self._channel_window_chars,
            enable_phi=self._enable_phi,
            enable_pci=self._enable_pci,
        )
        self._redactors[key] = redactor
        return redactor

    def feed(self, key: str, text: str) -> str:
        return self._channel(key).feed(text)

    def flush(self, key: str) -> str:
        redactor = self._redactors.pop(key, None)
        if redactor is None:
            return ""
        text = redactor.flush()
        self._completed_hits.update(redactor.stats.entity_hits)
        self._closed_windows[key] = redactor.window_chars
        return text

    def flush_all(self) -> list[tuple[str, str]]:
        """Flush every channel in creation order and clear the set."""

        pending: list[tuple[str, str]] = []
        for key in list(self._redactors):
            text = self.flush(key)
            if text:
                pending.append((key, text))
        return pending
