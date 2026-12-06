# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""Per-call capture manifest: attachments, skills, MCP and tool use.

The gateway already commits the SHA-256 of the request and response. This
module extracts the *structured* parts of a call that a digest cannot show a
reader later:

* attachments, with the actual bytes written to a content-addressed store
  (a ``data:`` URL or inline base64 part); URL-only parts are recorded as a
  reference and are never fetched, because fetching caller-controlled URLs
  from the gateway is an SSRF primitive;
* skills named in the request, and whether the response used them;
* MCP servers named with a URL, transport and API-key *fingerprint* — never the
  key itself — and whether a tool from that server was called;
* tool calls and their arguments, bounded by ``MAX_TEXT_BYTES``.

The manifest is canonical JSON. The caller hashes it and binds that hash into
the signed evidence record; the attachment blobs are addressed by SHA-256 and
can be re-hashed independently. No raw credential is ever serialised.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock
from typing import Any
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

CAPTURE_VERSION = "aegis-capture/v2"
MAX_TEXT_BYTES = 64 * 1024
MAX_ATTACHMENTS = 64
MAX_ATTACHMENT_BYTES = 8 * 1024 * 1024
MAX_TOTAL_ATTACHMENT_BYTES = 32 * 1024 * 1024
MAX_REASONING_ENTRIES = 32

_DATA_URL = re.compile(r"^data:([^;,]+)?(;base64)?,(.*)$", re.S)
_SECRET_KEYS = frozenset(
    {"api_key", "apikey", "key", "token", "authorization", "auth", "secret", "password"}
)


class CaptureStorageError(RuntimeError):
    """An attachment could not be committed to the local content store."""


class CaptureSignatureError(RuntimeError):
    """A required sender signature is absent or invalid."""


class CaptureStore:
    """Content-addressed attachment store rooted at ``root``.

    Files are named by their SHA-256 and written with mode ``0600`` through a
    temporary file plus ``os.replace``, so a reader never sees a partial blob.
    This store is for offline/non-seccomp use; the gateway uses ``CaptureSpool``
    because its post-lockdown filter forbids new file opens.
    """

    def __init__(self, root: Path) -> None:
        self.root = Path(root)

    def put(self, data: bytes) -> tuple[str, str]:
        digest = hashlib.sha256(data).hexdigest()
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            destination = self.root / digest
            if not destination.exists():
                temporary = self.root / f".{digest}.{os.getpid()}.tmp"
                descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                try:
                    with os.fdopen(descriptor, "wb") as handle:
                        handle.write(data)
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.replace(temporary, destination)
                finally:
                    if temporary.exists():
                        temporary.unlink(missing_ok=True)
            return digest, str(destination.relative_to(self.root.parent))
        except OSError as exc:
            raise CaptureStorageError(str(exc)) from exc


class CaptureSpool:
    """Append-only attachment spool opened *before* the seccomp lockdown.

    The gateway's steady-state request path must not open files: the seccomp
    profile intentionally kills the process on a new file open after startup.
    ``CaptureSpool`` takes one append-only fd at startup. Each attachment is a
    length-prefixed frame (header JSON + raw bytes) written with ``write`` and
    ``fsync``; the returned token is ``spool:<offset>:<length>``. The bytes are
    durable and content-addressed by the digest in the frame and manifest.
    """

    MAGIC = b"AEGIS-CAPTURE-SPOOL-V1\n"

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = Lock()
        try:
            self._descriptor = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
            self._offset = os.fstat(self._descriptor).st_size
            if self._offset == 0:
                _write_all(self._descriptor, self.MAGIC)
                os.fsync(self._descriptor)
                self._offset = len(self.MAGIC)
        except OSError as exc:
            raise CaptureStorageError(str(exc)) from exc

    def put(self, data: bytes) -> tuple[str, str]:
        digest = hashlib.sha256(data).hexdigest()
        header = json.dumps(
            {"digest": digest, "size": len(data)}, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        frame = len(header).to_bytes(4, "big") + header + data
        try:
            with self._lock:
                offset = self._offset
                _write_all(self._descriptor, frame)
                os.fsync(self._descriptor)
                self._offset += len(frame)
        except OSError as exc:
            raise CaptureStorageError(str(exc)) from exc
        return digest, f"spool:{offset}:{len(frame)}"

    def close(self) -> None:
        with self._lock:
            if self._descriptor >= 0:
                os.close(self._descriptor)
                self._descriptor = -1


def _write_all(descriptor: int, payload: bytes) -> None:
    view = memoryview(payload)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError("short write to capture spool")
        view = view[written:]


def canonical_capture(manifest: dict[str, Any]) -> bytes:
    """Byte-canonical form used for the manifest hash and signature."""
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def capture_hash(manifest: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_capture(manifest)).hexdigest()


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fingerprint(value: object) -> str:
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:16]


def _json(value: bytes | None) -> dict[str, Any] | None:
    if not value:
        return None
    try:
        parsed = json.loads(value)
    except (ValueError, UnicodeDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _decode_data_url(value: str, max_bytes: int) -> tuple[bytes, str] | None:
    match = _DATA_URL.match(value)
    if not match:
        return None
    media_type = match.group(1) or "application/octet-stream"
    payload = match.group(3)
    try:
        if match.group(2):
            data = base64.b64decode(payload, validate=True)
        else:
            from urllib.parse import unquote_to_bytes

            data = unquote_to_bytes(payload)
    except (ValueError, binascii.Error):
        return None
    if len(data) > max_bytes:
        return None
    return data, media_type


def _safe_text(value: Any, limit: int = 240) -> str:
    if not isinstance(value, str):
        return ""
    return value.replace("\x00", "")[:limit]


def _headers_from(context: Mapping[str, Any] | None) -> dict[str, str]:
    if not context:
        return {}
    raw = context.get("headers")
    if not isinstance(raw, Mapping):
        raw = context
    return {
        str(key).lower(): value
        for key, value in raw.items()
        if isinstance(value, str) and key not in {"source", "api_key_fingerprint"}
    }


def sender_statement(
    request_sha256: str,
    actor: Mapping[str, Any],
    use: Mapping[str, Any],
    timestamp: str,
) -> bytes:
    """Canonical bytes a sender signs with Ed25519.

    Exported so an SDK and the gateway derive exactly the same bytes. The
    statement binds the request digest, the actor/use routing fields and the
    sender timestamp; the gateway verifies it and stores the statement beside
    the signature.
    """
    return json.dumps(
        {
            "request_sha256": request_sha256,
            "actor": actor,
            "use": use,
            "timestamp": timestamp,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _actor_and_use(
    context: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, str]]:
    headers = _headers_from(context)
    source = _safe_text(context.get("source") if context else "gateway", 40) or "gateway"
    email = headers.get("x-aegis-actor-email", "")
    actor = {
        "id": _safe_text(headers.get("x-aegis-actor-id"), 200),
        "email_sha256": _sha256_hex(email.encode()) if email else "",
        "role": _safe_text(headers.get("x-aegis-actor-role"), 120),
        "source": source,
        "api_key_fingerprint": _safe_text(
            headers.get("x-aegis-api-key-fingerprint")
            or (context or {}).get("api_key_fingerprint"),
            32,
        ),
    }
    sequence = headers.get("x-aegis-use-sequence", "")
    use = {
        "case": _safe_text(headers.get("x-aegis-use-case"), 200),
        "workload": _safe_text(headers.get("x-aegis-workload"), 200),
        "trace_id": _safe_text(headers.get("x-aegis-trace-id"), 200),
        "conversation_id": _safe_text(headers.get("x-aegis-conversation-id"), 200),
        "parent_request_id": _safe_text(headers.get("x-aegis-parent-request-id"), 200),
        "sequence": int(sequence) if sequence.isdigit() else -1,
    }
    return actor, use, headers


def _sender(
    headers: Mapping[str, str],
    request_sha256: str,
    actor: Mapping[str, Any],
    use: Mapping[str, Any],
    captured_at: str,
) -> dict[str, Any]:
    public_key = headers.get("x-aegis-sender-public-key", "")
    signature = headers.get("x-aegis-sender-signature", "")
    if not public_key and not signature:
        return {"present": False, "verified": False}
    timestamp = headers.get("x-aegis-sender-timestamp", captured_at)
    statement = sender_statement(request_sha256, actor, use, timestamp)
    result: dict[str, Any] = {
        "present": True,
        "verified": False,
        "algorithm": "Ed25519",
        "timestamp": timestamp,
        "statement_sha256": _sha256_hex(statement),
        "statement": statement.decode("utf-8"),
        "key_id": headers.get("x-aegis-sender-key-id", ""),
    }
    try:
        public_bytes = base64.b64decode(public_key, validate=True)
        signature_bytes = base64.b64decode(signature, validate=True)
        if len(public_bytes) != 32:
            raise ValueError("public key must be 32 raw bytes")
        if len(signature_bytes) != 64:
            raise ValueError("signature must be 64 bytes")
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(signature_bytes, statement)
    except (ValueError, binascii.Error, InvalidSignature) as exc:
        result["error"] = type(exc).__name__
        return result
    result.update(
        {
            "verified": True,
            "public_key": public_bytes.hex(),
            "signature": base64.b64encode(signature_bytes).decode("ascii"),
            "key_id": result["key_id"] or _sha256_hex(public_bytes)[:16],
        }
    )
    return result


def _reasoning_entries(response: dict[str, Any] | None) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    if not response:
        return entries

    def add(value: Any, source: str) -> None:
        if len(entries) >= MAX_REASONING_ENTRIES:
            return
        text = ""
        if isinstance(value, str):
            text = value
        elif isinstance(value, dict):
            text = str(value.get("text") or value.get("thinking") or value.get("content") or "")
        if not text:
            return
        encoded = text.encode("utf-8", "replace")
        digest = _sha256_hex(encoded)
        if digest in seen:
            return
        seen.add(digest)
        entries.append(
            {
                "source": source,
                "text": text if len(encoded) <= MAX_TEXT_BYTES else text[:MAX_TEXT_BYTES],
                "sha256": digest,
                "size": len(encoded),
                "truncated": len(encoded) > MAX_TEXT_BYTES,
            }
        )

    for choice in response.get("choices") or []:
        if not isinstance(choice, dict):
            continue
        message = choice.get("message")
        if not isinstance(message, dict):
            continue
        for key in ("reasoning_content", "reasoning", "thinking"):
            value = message.get(key)
            if isinstance(value, list):
                for item in value:
                    add(item, f"choices.message.{key}")
            else:
                add(value, f"choices.message.{key}")
    for key in ("reasoning", "reasoning_content", "thinking"):
        add(response.get(key), f"response.{key}")
    output = response.get("output")
    if isinstance(output, list):
        for item in output:
            if isinstance(item, dict) and item.get("type") in {"reasoning", "thinking"}:
                add(item, "response.output")
    usage = response.get("usage")
    if isinstance(usage, dict) and entries:
        tokens = usage.get("reasoning_tokens") or usage.get("completion_tokens_details")
        if isinstance(tokens, dict):
            tokens = tokens.get("reasoning_tokens")
        if isinstance(tokens, int) and not isinstance(tokens, bool):
            entries[0]["reasoning_tokens"] = tokens
    return entries


def _tool_names(response: dict[str, Any] | None) -> set[str]:
    names: set[str] = set()
    if not response:
        return names
    candidates: list[Any] = []
    for choice in response.get("choices") or []:
        if isinstance(choice, dict):
            message = choice.get("message")
            if isinstance(message, dict):
                candidates.extend(message.get("tool_calls") or [])
    candidates.extend(response.get("tool_calls") or [])
    for call in candidates:
        if not isinstance(call, dict):
            continue
        function = call.get("function")
        if isinstance(function, dict) and isinstance(function.get("name"), str):
            names.add(function["name"])
        elif isinstance(call.get("name"), str):
            names.add(call["name"])
    return names


def _tool_calls(response: dict[str, Any] | None) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    if not response:
        return calls
    raw: list[Any] = []
    for choice in response.get("choices") or []:
        if isinstance(choice, dict) and isinstance(choice.get("message"), dict):
            raw.extend(choice["message"].get("tool_calls") or [])
    raw.extend(response.get("tool_calls") or [])
    for call in raw:
        if not isinstance(call, dict):
            continue
        function_candidate = call.get("function")
        function: dict[str, Any] = (
            function_candidate if isinstance(function_candidate, dict) else {}
        )
        name = function.get("name") or call.get("name")
        arguments = function.get("arguments") if function else call.get("arguments")
        if not isinstance(name, str):
            continue
        if isinstance(arguments, str):
            arguments_text = arguments
        elif arguments is None:
            arguments_text = ""
        else:
            arguments_text = json.dumps(arguments, sort_keys=True, ensure_ascii=False)
        encoded = arguments_text.encode("utf-8", "replace")
        calls.append(
            {
                "name": name,
                "arguments_sha256": _sha256_hex(encoded),
                "arguments_size": len(encoded),
                "arguments": (
                    arguments_text
                    if len(encoded) <= MAX_TEXT_BYTES
                    else arguments_text[:MAX_TEXT_BYTES]
                ),
                "arguments_truncated": len(encoded) > MAX_TEXT_BYTES,
            }
        )
    return calls


def _skill_entries(request: dict[str, Any]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    raw = request.get("skills")
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                entries.append({"name": _safe_text(item), "source": "skills"})
            elif isinstance(item, dict) and isinstance(item.get("name"), str):
                entries.append(
                    {
                        "name": _safe_text(item["name"]),
                        "version": _safe_text(item.get("version")),
                        "source": "skills",
                    }
                )
    tools = request.get("tools")
    if isinstance(tools, list):
        for item in tools:
            if not isinstance(item, dict):
                continue
            is_skill = item.get("type") == "skill" or str(item.get("name", "")).startswith("skill")
            if is_skill and isinstance(item.get("name"), str):
                entries.append(
                    {
                        "name": _safe_text(item["name"]),
                        "version": _safe_text(item.get("version")),
                        "source": "tools",
                    }
                )
    return entries


def _mcp_entries(request: dict[str, Any], used_names: set[str]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    raw: list[Any] = []
    for key in ("mcp", "mcp_servers", "mcp_connections"):
        value = request.get(key)
        if isinstance(value, list):
            raw.extend(value)
    tools = request.get("tools")
    if isinstance(tools, list):
        raw.extend(
            item
            for item in tools
            if isinstance(item, dict)
            and (item.get("type") == "mcp" or "server_url" in item or "mcp_server" in item)
        )
    for item in raw:
        if not isinstance(item, dict):
            continue
        url = (
            item.get("url")
            or item.get("server_url")
            or item.get("endpoint")
            or item.get("mcp_server")
        )
        url_text = _safe_text(url, 500)
        parsed = urlparse(url_text) if url_text else None
        name = _safe_text(item.get("name") or (parsed.hostname if parsed else ""))
        key_material = ""
        for key in ("api_key", "apiKey", "token", "authorization", "secret"):
            if isinstance(item.get(key), str) and item[key]:
                key_material = item[key]
                break
        headers = item.get("headers")
        if not key_material and isinstance(headers, dict):
            for header, value in headers.items():
                if str(header).lower() in {"authorization", "x-api-key", "api-key"} and isinstance(
                    value, str
                ):
                    key_material = value
                    break
        tool_values = item.get("tools") or item.get("tool_names") or []
        tool_names = [
            _safe_text(tool.get("name") if isinstance(tool, dict) else tool)
            for tool in tool_values
            if isinstance(tool, (str, dict))
        ]
        tool_names = [tool for tool in tool_names if tool]
        used = bool(
            tool_names
            and any(
                called == tool or called.endswith(f"__{tool}") or called.endswith(f".{tool}")
                for called in used_names
                for tool in tool_names
            )
        ) or bool(used_names and name and any(name in called for called in used_names))
        entry: dict[str, Any] = {
            "name": name,
            "url_sha256": _sha256_hex(url_text.encode()) if url_text else "",
            "host": (parsed.hostname or "") if parsed else "",
            "transport": _safe_text(item.get("transport") or item.get("type")),
            "tools": tool_names,
            "used": used,
        }
        if key_material:
            entry["api_key_fingerprint"] = _fingerprint(key_material)
        entries.append(entry)
    return entries


def _attachments(
    value: Any,
    *,
    path: str,
    store: CaptureStore | CaptureSpool | None,
    state: dict[str, Any],
) -> None:
    if isinstance(value, dict):
        node_type = value.get("type")
        media_type = _safe_text(value.get("media_type") or value.get("mime_type"), 120)
        name = _safe_text(value.get("filename") or value.get("name"), 200)
        raw: str | None = None
        source = path
        if node_type in {"image_url", "input_image"}:
            image = value.get("image_url")
            if isinstance(image, dict):
                raw = image.get("url") if isinstance(image.get("url"), str) else None
            elif isinstance(image, str):
                raw = image
        elif node_type in {"file", "input_file", "document", "image"}:
            file_candidate = value.get("file")
            file_obj: dict[str, Any] = file_candidate if isinstance(file_candidate, dict) else value
            source_candidate = file_obj.get("source")
            source_obj: dict[str, Any] = (
                source_candidate if isinstance(source_candidate, dict) else file_obj
            )
            raw = (
                source_obj.get("data")
                or source_obj.get("file_data")
                or source_obj.get("base64")
                or file_obj.get("file_data")
            )
            media_type = media_type or _safe_text(
                source_obj.get("media_type") or file_obj.get("mime_type"), 120
            )
            name = name or _safe_text(file_obj.get("filename"), 200)
            if not raw and isinstance(source_obj.get("url"), str):
                raw = source_obj["url"]
        if isinstance(raw, str) and raw:
            decoded = _decode_data_url(raw, MAX_ATTACHMENT_BYTES)
            if decoded is not None:
                data, detected_type = decoded
                media_type = media_type or detected_type
                digest = _sha256_hex(data)
                if digest not in state["seen"] and len(state["attachments"]) < MAX_ATTACHMENTS:
                    state["seen"].add(digest)
                    storage = ""
                    if store is not None:
                        _, storage = store.put(data)
                    state["attachments"].append(
                        {
                            "kind": "inline",
                            "name": name,
                            "media_type": media_type or "application/octet-stream",
                            "size": len(data),
                            "sha256": digest,
                            "storage": storage,
                            "source": source,
                        }
                    )
                    state["total_bytes"] += len(data)
            elif raw.startswith(("http://", "https://")):
                parsed = urlparse(raw)
                state["attachments"].append(
                    {
                        "kind": "url_reference",
                        "name": name,
                        "media_type": media_type or "",
                        "url_sha256": _sha256_hex(raw.encode()),
                        "host": parsed.hostname or "",
                        "source": source,
                    }
                )
            elif any(key in value for key in ("file_id", "id")):
                state["attachments"].append(
                    {
                        "kind": "file_id",
                        "name": name,
                        "media_type": media_type or "",
                        "id_sha256": _sha256_hex(
                            str(value.get("file_id") or value.get("id")).encode()
                        ),
                        "source": source,
                    }
                )
        elif any(key in value for key in ("file_id", "id")):
            state["attachments"].append(
                {
                    "kind": "file_id",
                    "name": name,
                    "media_type": media_type or "",
                    "id_sha256": _sha256_hex(str(value.get("file_id") or value.get("id")).encode()),
                    "source": source,
                }
            )
        for key, item in value.items():
            if key in {"api_key", "apiKey", "authorization", "token", "secret"}:
                continue
            _attachments(item, path=f"{path}.{key}", store=store, state=state)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _attachments(item, path=f"{path}[{index}]", store=store, state=state)


def extract_capture_manifest(
    request_bytes: bytes,
    response_bytes: bytes | None = None,
    *,
    store: CaptureStore | CaptureSpool | None = None,
    context: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Extract a canonical, signable capture manifest from one call.

    Returns ``None`` when the request is not a JSON object. A non-JSON body is
    still covered by the existing request hash; there is no structured metadata
    to add.

    ``context`` carries the request headers plus optional gateway context such
    as ``source`` and ``api_key_fingerprint``. A sender Ed25519 signature is
    verified when its headers are present; with
    ``context["require_sender_signature"]`` an absent or invalid signature
    raises :class:`CaptureSignatureError`.
    """
    request = _json(request_bytes)
    if request is None:
        return None
    response = _json(response_bytes)
    request_sha = _sha256_hex(request_bytes)
    captured_at = datetime.now(UTC).isoformat()
    actor, use, headers = _actor_and_use(context)
    sender = _sender(headers, request_sha, actor, use, captured_at)
    if context and context.get("require_sender_signature"):
        if not sender.get("present") or not sender.get("verified"):
            raise CaptureSignatureError("a valid sender Ed25519 signature is required")
    state: dict[str, Any] = {
        "attachments": [],
        "seen": set(),
        "total_bytes": 0,
    }
    _attachments(request, path="request", store=store, state=state)
    used = _tool_names(response)
    skills = _skill_entries(request)
    for skill in skills:
        skill["used"] = skill["name"] in used
    mcp = _mcp_entries(request, used)
    calls = _tool_calls(response)
    manifest: dict[str, Any] = {
        "version": CAPTURE_VERSION,
        "captured_at": captured_at,
        "request_sha256": request_sha,
        "response_sha256": _sha256_hex(response_bytes) if response_bytes else "",
        "actor": actor,
        "use": use,
        "sender": sender,
        "reasoning": _reasoning_entries(response),
        "attachments": state["attachments"],
        "skills": skills,
        "mcp": mcp,
        "tool_calls": calls,
        "truncated": state["total_bytes"] > MAX_TOTAL_ATTACHMENT_BYTES,
    }
    return manifest
