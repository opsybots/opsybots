# SPDX-License-Identifier: Apache-2.0
"""The GitHub REST calls tools/release makes, through urllib (standard library only).

Reads (runs, pull requests, check runs, refs) everywhere, and issue writes for the supported-lines
scan only. The token is GITHUB_TOKEN in a workflow (with the job's declared permissions) or
`gh auth token` on a laptop.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.github.com"
NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')
GET_ATTEMPTS = 3  # only reads are retried: a write that failed may have landed, and a replay could duplicate it
BACKOFF = (2, 4)  # seconds slept before the second and the third attempt


class GitHubError(Exception):
    """A failed GitHub call. `status` is the HTTP status code when GitHub answered with one, else None."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class GitHub:
    def __init__(self, repo: str, token: str, opener=urllib.request.urlopen, sleep=time.sleep):
        self.repo = repo
        self.token = token
        self.opener = opener
        self.sleep = sleep

    def _request(self, url: str, method: str = "GET", body: dict | None = None):
        data = json.dumps(body).encode() if body is not None else None
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "opsybots-release",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        attempts = GET_ATTEMPTS if method == "GET" else 1
        for attempt in range(attempts):
            req = urllib.request.Request(url, method=method, data=data, headers=headers)
            try:
                with self.opener(req, timeout=30) as resp:
                    raw = resp.read().decode()
                    link = resp.headers.get("Link", "")
                return (json.loads(raw) if raw.strip() else None), link
            except urllib.error.HTTPError as e:
                if method == "GET" and attempt < attempts - 1 and (e.code == 429 or e.code >= 500):
                    self.sleep(BACKOFF[attempt])
                    continue
                try:
                    detail = e.read().decode(errors="replace")[:500]
                except Exception:  # a body that cannot be read still leaves the error to raise
                    detail = ""
                raise GitHubError(f"{method} {url}: HTTP {e.code}: {detail}", status=e.code) from e
            except Exception as e:  # urllib raises several types; every one is a failed call here
                raise GitHubError(f"{method} {url}: {e}") from e

    def url(self, path: str, params: dict | None = None) -> str:
        path = path.replace("{repo}", self.repo)
        return f"{API}{path}" + (f"?{urllib.parse.urlencode(params)}" if params else "")

    def get(self, path: str, params: dict | None = None):
        return self._request(self.url(path, params))[0]

    def write(self, method: str, path: str, body: dict):
        return self._request(self.url(path), method, body)[0]

    def paged(self, path: str, key: str | None = None, params: dict | None = None, limit: int = 20) -> list:
        url, out = self.url(path, {**(params or {}), "per_page": 100}), []
        for _ in range(limit):
            body, link = self._request(url)
            out.extend(body[key] if key else body)
            m = NEXT.search(link or "")
            if not m:
                return out
            url = m.group(1)
        raise GitHubError(f"{path}: more than {limit} pages")
