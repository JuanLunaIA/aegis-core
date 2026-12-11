# Copyright (c) 2026 Juan Luna.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0; see LICENSE and NOTICE.
"""``aegis-sdk`` — offline bundle verification and gateway audit status.

Named ``aegis-sdk`` rather than ``aegis`` because the gateway distribution
already installs ``aegis`` and ``aegis-server`` as its server entry points; a
workstation with both installed must not have one silently shadow the other.

Exit codes are part of the interface:

``verify``
    0 verified · 1 failed · 2 unusable input · 3 incomplete (nothing failed,
    but the manifest signature was not checked, so tampering is not excluded)
``audit``
    0 status ok (and integrity valid, if asked) · 1 degraded or invalid ·
    2 unusable input or the gateway could not be queried
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from aegis_sdk import __version__
from aegis_sdk.audit import (
    DEFAULT_API_KEY_ENV,
    GatewayAuditError,
    fetch_audit_status,
    is_healthy,
)
from aegis_sdk.bundle import (
    BundleInputError,
    BundleReport,
    load_ed25519_public_key,
    verify_bundle,
)
from aegis_sdk.capture import verify_selective
from aegis_sdk.consistency import ConsistencyProof, verify_consistency
from aegis_sdk.detached import (
    ALGORITHMS,
    DetachedInputError,
    load_detached_public_key,
    verify_detached,
)
from aegis_sdk.proof import AegisProofError
from aegis_sdk.timestamp import TimestampInputError, verify_timestamp

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3

_MAX_KEY_FILE_BYTES = 4096
_MAX_JSON_FILE_BYTES = 4 * 1024 * 1024

_VERIFY_EXIT = {"verified": EXIT_OK, "failed": EXIT_FAILED, "incomplete": EXIT_INCOMPLETE}
_VERDICT = {
    "verified": "VERIFIED — integrity consistent and the manifest signature verifies "
    "against the supplied key",
    "failed": "FAILED — see the failing check above",
    "incomplete": "INCOMPLETE — nothing failed, but the manifest signature was NOT checked; "
    "the digests detect corruption, not tampering",
}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis-sdk",
        description="Verify Aegis forensic bundles offline and read gateway audit status.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    verify = commands.add_parser(
        "verify",
        help="verify a forensic bundle ZIP offline",
        description="Verify a forensic bundle ZIP without contacting any gateway.",
    )
    verify.add_argument("bundle", type=Path, nargs="?", help="path to the bundle ZIP")
    verify.add_argument(
        "--selective",
        type=Path,
        metavar="BUNDLE_JSON",
        help="verify an Aegis Capture aegis-selective/v1 disclosure",
    )
    verify.add_argument(
        "--consistency",
        type=Path,
        metavar="PROOF_JSON",
        help="verify an aegis-mmr-consistency-v1 document instead of a bundle",
    )
    verify.add_argument(
        "--old-root",
        help="independently trusted lowercase 64-hex root at old_count (with --consistency)",
    )
    verify.add_argument(
        "--detached-signature",
        type=Path,
        metavar="SIGNATURE",
        help="verify a detached signature instead of a bundle",
    )
    verify.add_argument("--message", type=Path, help="exact message bytes for --detached-signature")
    verify.add_argument("--algorithm", choices=ALGORITHMS, help="detached-signature algorithm")
    verify.add_argument("--timestamp-request", type=Path, help="exact RFC 3161 request TSQ")
    verify.add_argument("--timestamp-response", type=Path, help="RFC 3161 response TSR to verify")
    verify.add_argument(
        "--ca-file", type=Path, help="trusted CA bundle for RFC 3161 CMS verification"
    )
    verify.add_argument(
        "--untrusted", type=Path, help="optional untrusted RFC 3161 certificate chain"
    )
    verify.add_argument(
        "--public-key",
        type=Path,
        help="out-of-band public key: Ed25519 PEM/hex/raw or ML-DSA-65 hex/raw",
    )
    verify.add_argument(
        "--trusted-root",
        help="lowercase 64-hex MMR root you already trust; compared with the terminal root",
    )
    verify.add_argument(
        "--trusted-coverage-root",
        help="independently trusted Capture coverage Merkle root (with --selective)",
    )
    verify.add_argument("--json", action="store_true", help="emit a JSON report")

    audit = commands.add_parser(
        "audit",
        help="read /v1/audit/health (and optionally /integrity) from a gateway",
        description="Print a gateway's own audit status as deterministic JSON.",
    )
    audit.add_argument("gateway_url", help="gateway base URL, e.g. https://gateway.example")
    audit.add_argument(
        "--integrity",
        action="store_true",
        help="also call /v1/audit/integrity (O(N) over the retained window)",
    )
    audit.add_argument(
        "--api-key-env",
        default=DEFAULT_API_KEY_ENV,
        help=f"environment variable holding the audit key (default: {DEFAULT_API_KEY_ENV}); "
        "keys are never taken on the command line",
    )
    audit.add_argument(
        "--timeout", type=float, default=10.0, help="socket timeout in seconds, per request"
    )
    return parser


def _print_report(report: BundleReport, as_json: bool, out: TextIO) -> None:
    if as_json:
        out.write(json.dumps(report.to_mapping(), sort_keys=True, indent=2) + "\n")
        return
    for check in report.checks:
        out.write(f"{check.status.upper():<5} {check.name:<19} {check.detail}\n")
    out.write(f"RESULT: {_VERDICT[report.result]}\n")


def _read_json_object(path: Path) -> dict[str, object]:
    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate JSON key")
        return result

    try:
        with path.open("rb") as handle:
            raw = handle.read(_MAX_JSON_FILE_BYTES + 1)
    except OSError as exc:
        raise BundleInputError(f"cannot read JSON proof: {exc}") from exc
    if len(raw) > _MAX_JSON_FILE_BYTES:
        raise BundleInputError("JSON proof exceeds the 4 MiB input bound")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except (UnicodeDecodeError, ValueError) as exc:
        raise BundleInputError(f"JSON proof is not strict UTF-8 JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise BundleInputError("JSON proof must be an object")
    return value


def _verify_selective(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    try:
        if args.bundle is not None or args.public_key is not None or args.old_root is not None:
            raise BundleInputError(
                "selective mode cannot be combined with bundle/key/old-root options"
            )
        bundle = _read_json_object(args.selective)
    except BundleInputError as exc:
        err.write(f"aegis-sdk verify: {exc}\n")
        return EXIT_USAGE
    verification = verify_selective(
        bundle,
        trusted_root=args.trusted_root,
        trusted_coverage_root=args.trusted_coverage_root,
    )
    result = (
        "failed"
        if not verification["ok"]
        else "incomplete"
        if verification["trust"] == "missing"
        else "verified"
    )
    detail = verification.get("reason") or (
        f"{verification['records']} records + {verification['coverage']} coverage; "
        f"trust={verification['trust']}"
    )
    if args.json:
        out.write(
            json.dumps({"result": result, "verification": verification}, sort_keys=True, indent=2)
            + "\n"
        )
    else:
        out.write(f"{result.upper()} selective_proof {detail}\n")
    return (
        EXIT_FAILED
        if result == "failed"
        else EXIT_INCOMPLETE
        if result == "incomplete"
        else EXIT_OK
    )


def _verify_consistency(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    try:
        if args.bundle is not None or args.public_key is not None:
            raise BundleInputError("--consistency cannot be combined with a bundle or public key")
        if args.old_root is None or args.trusted_root is None:
            raise BundleInputError("--consistency requires --old-root and --trusted-root")
        document = _read_json_object(args.consistency)
        proof = ConsistencyProof.from_mapping(document)
    except (BundleInputError, AegisProofError) as exc:
        err.write(f"aegis-sdk verify: {exc}\n")
        return EXIT_USAGE
    ok = verify_consistency(proof, args.old_root, args.trusted_root)
    result = "verified" if ok else "failed"
    detail = (
        f"append-only prefix {proof.old_count} -> {proof.new_count}; "
        f"{len(proof.old_peaks)} old peak paths"
    )
    if args.json:
        out.write(
            json.dumps(
                {
                    "result": result,
                    "checks": [
                        {
                            "name": "mmr_consistency",
                            "status": "pass" if ok else "fail",
                            "detail": detail,
                        }
                    ],
                },
                sort_keys=True,
                indent=2,
            )
            + "\n"
        )
    else:
        out.write(
            f"{'PASS' if ok else 'FAIL'} mmr_consistency {detail}\nRESULT: {result.upper()}\n"
        )
    return EXIT_OK if ok else EXIT_FAILED


def _read_bounded(path: Path, label: str, limit: int) -> bytes:
    try:
        with path.open("rb") as handle:
            data = handle.read(limit + 1)
    except OSError as exc:
        raise DetachedInputError(f"cannot read {label}: {exc}") from exc
    if len(data) > limit:
        raise DetachedInputError(f"{label} exceeds the {limit}-byte input bound")
    return data


def _verify_detached(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    try:
        if args.bundle is not None or args.trusted_root is not None or args.old_root is not None:
            raise DetachedInputError("detached mode cannot be combined with bundle or MMR options")
        if args.message is None or args.public_key is None or args.algorithm is None:
            raise DetachedInputError(
                "detached mode requires --message, --public-key and --algorithm"
            )
        key_bytes = _read_bounded(args.public_key, "public key", _MAX_KEY_FILE_BYTES)
        signature = _read_bounded(args.detached_signature, "signature", 4096)
        message = _read_bounded(args.message, "message", 64 * 1024 * 1024)
        public_key = load_detached_public_key(key_bytes, args.algorithm)
        outcome = verify_detached(message, signature, public_key, args.algorithm)
    except DetachedInputError as exc:
        err.write(f"aegis-sdk verify: {exc}\n")
        return EXIT_USAGE
    result = "verified" if outcome is True else "failed" if outcome is False else "incomplete"
    detail = (
        f"{args.algorithm} over the exact message bytes"
        if outcome is not None
        else f"{args.algorithm} backend is unavailable; signature not checked"
    )
    if args.json:
        out.write(
            json.dumps(
                {
                    "result": result,
                    "algorithm": args.algorithm,
                    "checks": [
                        {
                            "name": "detached_signature",
                            "status": "pass"
                            if outcome is True
                            else "fail"
                            if outcome is False
                            else "skip",
                            "detail": detail,
                        }
                    ],
                },
                sort_keys=True,
                indent=2,
            )
            + "\n"
        )
    else:
        out.write(f"{result.upper()} detached_signature {detail}\n")
    return EXIT_OK if outcome is True else EXIT_FAILED if outcome is False else EXIT_INCOMPLETE


def _verify_timestamp(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    try:
        if args.bundle is not None or args.public_key is not None or args.trusted_root is not None:
            raise TimestampInputError(
                "timestamp mode cannot be combined with bundle/key/root options"
            )
        if args.timestamp_request is None or args.ca_file is None:
            raise TimestampInputError("timestamp mode requires --timestamp-request and --ca-file")
        request = _read_bounded(args.timestamp_request, "timestamp request", 4096)
        response = _read_bounded(args.timestamp_response, "timestamp response", 1024 * 1024)
        outcome = verify_timestamp(
            request, response, ca_file=args.ca_file, untrusted_file=args.untrusted
        )
    except (DetachedInputError, TimestampInputError) as exc:
        err.write(f"aegis-sdk verify: {exc}\n")
        return EXIT_USAGE
    result = "verified" if outcome is True else "failed" if outcome is False else "incomplete"
    detail = (
        "request binding and CMS certificate path verified"
        if outcome is not None
        else "OpenSSL is unavailable; timestamp not checked"
    )
    if args.json:
        out.write(
            json.dumps(
                {
                    "result": result,
                    "checks": [
                        {
                            "name": "rfc3161",
                            "status": "pass"
                            if outcome is True
                            else "fail"
                            if outcome is False
                            else "skip",
                            "detail": detail,
                        }
                    ],
                },
                sort_keys=True,
                indent=2,
            )
            + "\n"
        )
    else:
        out.write(f"{result.upper()} rfc3161 {detail}\n")
    return EXIT_OK if outcome is True else EXIT_FAILED if outcome is False else EXIT_INCOMPLETE


def _verify(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    modes = sum(
        value is not None
        for value in (
            args.selective,
            args.consistency,
            args.timestamp_response,
            args.detached_signature,
        )
    )
    if modes > 1:
        err.write(
            "aegis-sdk verify: selective, consistency, timestamp and detached modes are exclusive\n"
        )
        return EXIT_USAGE
    if args.selective is not None:
        return _verify_selective(args, out, err)
    if args.trusted_coverage_root is not None:
        err.write("aegis-sdk verify: --trusted-coverage-root requires --selective\n")
        return EXIT_USAGE
    if args.consistency is not None:
        return _verify_consistency(args, out, err)
    if args.timestamp_response is not None:
        return _verify_timestamp(args, out, err)
    if args.timestamp_request is not None or args.ca_file is not None or args.untrusted is not None:
        err.write("aegis-sdk verify: timestamp trust options require --timestamp-response\n")
        return EXIT_USAGE
    if args.detached_signature is not None:
        return _verify_detached(args, out, err)
    if args.message is not None or args.algorithm is not None:
        err.write("aegis-sdk verify: --message and --algorithm require --detached-signature\n")
        return EXIT_USAGE
    if args.bundle is None:
        err.write("aegis-sdk verify: a bundle ZIP is required unless --consistency is used\n")
        return EXIT_USAGE
    if args.old_root is not None:
        err.write("aegis-sdk verify: --old-root requires --consistency\n")
        return EXIT_USAGE
    public_key: bytes | None = None
    try:
        if args.public_key is not None:
            try:
                with args.public_key.open("rb") as handle:
                    # Any encoding of one Ed25519 key is far below this.
                    key_bytes = handle.read(_MAX_KEY_FILE_BYTES + 1)
            except OSError as exc:
                raise BundleInputError(f"cannot read public key: {exc}") from exc
            if len(key_bytes) > _MAX_KEY_FILE_BYTES:
                raise BundleInputError("public key file is too large to be one Ed25519 key")
            public_key = load_ed25519_public_key(key_bytes)
        report = verify_bundle(args.bundle, public_key=public_key, trusted_root=args.trusted_root)
    except BundleInputError as exc:
        err.write(f"aegis-sdk verify: {exc}\n")
        return EXIT_USAGE
    _print_report(report, args.json, out)
    return _VERIFY_EXIT[report.result]


def _audit(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    api_key = os.environ.get(args.api_key_env) or None
    try:
        report = fetch_audit_status(
            args.gateway_url,
            api_key=api_key,
            include_integrity=args.integrity,
            timeout=args.timeout,
        )
    except (GatewayAuditError, ValueError) as exc:
        err.write(f"aegis-sdk audit: {exc}\n")
        return EXIT_USAGE
    out.write(json.dumps(report, sort_keys=True, indent=2) + "\n")
    return EXIT_OK if is_healthy(report) else EXIT_FAILED


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "verify":
        return _verify(args, sys.stdout, sys.stderr)
    return _audit(args, sys.stdout, sys.stderr)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
