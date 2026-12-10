# Copyright 2026 Juan Luna
# SPDX-License-Identifier: Apache-2.0
"""The hot-path middleware stack must not re-enter BaseHTTPMiddleware."""

from __future__ import annotations

import pytest
from starlette.middleware.base import BaseHTTPMiddleware

from aegis.proxy.dmz_middleware import DMZSourceIPMiddleware
from aegis.proxy.edge import EdgeSecretMiddleware


@pytest.mark.parametrize(
    "middleware",
    [
        DMZSourceIPMiddleware,
        EdgeSecretMiddleware,
    ],
)
def test_hot_path_middleware_is_pure_asgi(middleware: type) -> None:
    assert not issubclass(middleware, BaseHTTPMiddleware)
    assert "__call__" in middleware.__dict__
