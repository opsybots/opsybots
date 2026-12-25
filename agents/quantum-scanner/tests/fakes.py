# SPDX-License-Identifier: Apache-2.0
"""A scripted boto3 client for scanner tests.

`responses` maps a boto3 method name to its scripted answer. A `list` is the pages of a
paginator; a `dict` is a direct call's response; a callable is called with the kwargs and returns
either; an `Exception` instance is raised by whichever path is used.
"""

from __future__ import annotations

from botocore.exceptions import ClientError


def access_denied(op: str) -> ClientError:
    return ClientError({"Error": {"Code": "AccessDenied", "Message": "not authorized"}}, op)


class _Paginator:
    def __init__(self, client: FakeClient, name: str):
        self._client = client
        self._name = name

    def paginate(self, **kw):
        self._client.calls.append((self._name, kw))
        result = self._client._resolve(self._name, kw)
        return iter(result if isinstance(result, list) else [result])


class FakeClient:
    def __init__(
        self, responses: dict[str, object], *, permissive: bool = False, service: str | None = None
    ):
        self.responses = responses
        self.permissive = permissive
        self.service = service
        self.calls: list[tuple[str, dict]] = []

    def _resolve(self, name: str, kw: dict):
        if name not in self.responses:
            if self.permissive:
                return {}
            raise AssertionError(f"unexpected call to {name}")
        value = self.responses[name]
        if callable(value):
            value = value(**kw)
        if isinstance(value, Exception):
            raise value
        return value

    def get_paginator(self, name: str) -> _Paginator:
        if name not in self.responses and not self.permissive:
            raise AssertionError(f"unexpected call to {name}")
        return _Paginator(self, name)

    def __getattr__(self, name: str):
        if name.startswith("_") or name in ("responses", "calls", "permissive", "service"):
            raise AttributeError(name)

        def call(**kw):
            self.calls.append((name, kw))
            return self._resolve(name, kw)

        return call


class FakeSession:
    """A session whose every client is permissive: one empty page per paginator, {} per call."""

    def __init__(self):
        self.requested: list[tuple[str, str | None]] = []

    def client(self, name: str, region_name: str | None = None) -> FakeClient:
        self.requested.append((name, region_name))
        return FakeClient({}, permissive=True, service=name)
