"""Dependency-free forensic query primitives."""

# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0

from aegis.forensics.search import (
    DEFAULT_PAGE_LIMIT,
    MAX_PAGE_LIMIT,
    AuditNodeLike,
    ForensicSearchQuery,
    SearchOrder,
    SearchPage,
    search_retained_nodes,
)

__all__ = [
    "DEFAULT_PAGE_LIMIT",
    "MAX_PAGE_LIMIT",
    "AuditNodeLike",
    "ForensicSearchQuery",
    "SearchOrder",
    "SearchPage",
    "search_retained_nodes",
]
