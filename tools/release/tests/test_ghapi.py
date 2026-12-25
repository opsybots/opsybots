# SPDX-License-Identifier: Apache-2.0
"""ghapi.GitHub: URL building, paging, writes, error bodies and GET retries, with the opener faked."""

import io
import json
import urllib.error

import pytest

from ghapi import GitHub, GitHubError

API = "https://api.github.com"


class Resp:
    """What urlopen returns: a body to read, and the response headers."""

    def __init__(self, body=b"", headers=None):
        self.body = body
        self.headers = headers or {}

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Opener:
    """Answers each request in turn: an exception is raised, anything else is returned."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.requests = []

    def __call__(self, req, timeout):
        self.requests.append(req)
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


def http_error(code, body=b""):
    return urllib.error.HTTPError(f"{API}/x", code, "error", {}, io.BytesIO(body))


def headers_of(req):
    return {k.lower(): v for k, v in req.header_items()}


def test_get_substitutes_the_repo_and_carries_the_query():
    op = Opener(Resp(b'{"ok": true}'))
    slept = []
    gh = GitHub("owner/repo", "tok", opener=op, sleep=slept.append)
    assert gh.get("/repos/{repo}/actions/runs", {"status": "success"}) == {"ok": True}
    req = op.requests[0]
    assert req.full_url == f"{API}/repos/owner/repo/actions/runs?status=success"
    assert req.get_method() == "GET"
    assert headers_of(req)["authorization"] == "Bearer tok"
    assert "content-type" not in headers_of(req)
    assert slept == []


def test_paged_follows_rel_next_even_when_rel_prev_comes_first():
    p1 = f"{API}/repos/owner/repo/things?page=1"
    p2 = f"{API}/repos/owner/repo/things?page=2"
    p3 = f"{API}/repos/owner/repo/things?page=3"
    op = Opener(
        Resp(b'[{"n": 1}]', {"Link": f'<{p2}>; rel="next", <{p3}>; rel="last"'}),
        Resp(b'[{"n": 2}]', {"Link": f'<{p1}>; rel="prev", <{p3}>; rel="next"'}),
        Resp(b'[{"n": 3}]'),
    )
    gh = GitHub("owner/repo", "tok", opener=op, sleep=lambda s: None)
    assert gh.paged("/repos/{repo}/things") == [{"n": 1}, {"n": 2}, {"n": 3}]
    assert [r.full_url for r in op.requests] == [f"{API}/repos/owner/repo/things?per_page=100", p2, p3]


def test_paged_takes_the_named_key_from_each_page():
    op = Opener(Resp(b'{"workflow_runs": [{"id": 7}], "total_count": 1}'))
    gh = GitHub("owner/repo", "tok", opener=op, sleep=lambda s: None)
    assert gh.paged("/repos/{repo}/actions/runs", key="workflow_runs") == [{"id": 7}]


def test_paged_raises_past_the_page_limit():
    link = {"Link": f'<{API}/x?page=2>; rel="next"'}
    op = Opener(Resp(b"[]", link), Resp(b"[]", link))
    gh = GitHub("owner/repo", "tok", opener=op, sleep=lambda s: None)
    with pytest.raises(GitHubError, match="more than 2 pages"):
        gh.paged("/x", limit=2)
    assert len(op.requests) == 2


def test_write_sends_the_json_body_with_its_content_type_and_method():
    op = Opener(Resp(b'{"number": 5}'))
    gh = GitHub("owner/repo", "tok", opener=op, sleep=lambda s: None)
    assert gh.write("POST", "/repos/{repo}/issues", {"title": "t"}) == {"number": 5}
    req = op.requests[0]
    assert req.get_method() == "POST"
    assert req.full_url == f"{API}/repos/owner/repo/issues"
    assert json.loads(req.data) == {"title": "t"}
    assert headers_of(req)["content-type"] == "application/json"


@pytest.mark.parametrize("raw", [b"", b"  \n"])
def test_an_empty_success_body_returns_none(raw):
    op = Opener(Resp(raw))
    gh = GitHub("owner/repo", "tok", opener=op, sleep=lambda s: None)
    assert gh.write("DELETE", "/repos/{repo}/issues/comments/1", {}) is None
    assert len(op.requests) == 1


def test_an_http_error_carries_the_response_body_in_the_message():
    op = Opener(http_error(404, b'{"message": "Not Found"}'))
    gh = GitHub("owner/repo", "tok", opener=op, sleep=lambda s: None)
    with pytest.raises(GitHubError, match=r"HTTP 404: .*Not Found") as exc:
        gh.get("/repos/{repo}/issues/9")
    assert "/repos/owner/repo/issues/9" in str(exc.value)
    assert len(op.requests) == 1


def test_an_http_error_body_is_cut_at_500_characters():
    op = Opener(http_error(400, b"Q" * 800))
    gh = GitHub("owner/repo", "tok", opener=op, sleep=lambda s: None)
    with pytest.raises(GitHubError) as exc:
        gh.write("POST", "/repos/{repo}/issues", {"title": "t"})
    assert "Q" * 500 in str(exc.value)
    assert "Q" * 501 not in str(exc.value)


def test_a_get_retries_a_503_once_and_sleeps_two_seconds_first():
    op = Opener(http_error(503), Resp(b'{"ok": 1}'))
    slept = []
    gh = GitHub("owner/repo", "tok", opener=op, sleep=slept.append)
    assert gh.get("/repos/{repo}/x") == {"ok": 1}
    assert slept == [2]
    assert len(op.requests) == 2


def test_a_get_gives_up_after_three_attempts_sleeping_two_then_four():
    op = Opener(http_error(429), http_error(500), http_error(502))
    slept = []
    gh = GitHub("owner/repo", "tok", opener=op, sleep=slept.append)
    with pytest.raises(GitHubError, match="HTTP 502"):
        gh.get("/repos/{repo}/x")
    assert slept == [2, 4]
    assert len(op.requests) == 3


def test_a_get_is_not_retried_on_a_client_error():
    op = Opener(http_error(404, b"{}"))
    slept = []
    gh = GitHub("owner/repo", "tok", opener=op, sleep=slept.append)
    with pytest.raises(GitHubError, match="HTTP 404"):
        gh.get("/repos/{repo}/x")
    assert slept == []
    assert len(op.requests) == 1


def test_a_write_is_never_retried_even_on_a_503():
    op = Opener(http_error(503))
    slept = []
    gh = GitHub("owner/repo", "tok", opener=op, sleep=slept.append)
    with pytest.raises(GitHubError, match="HTTP 503"):
        gh.write("POST", "/repos/{repo}/issues", {"title": "t"})
    assert slept == []
    assert len(op.requests) == 1


class UnreadableError(urllib.error.HTTPError):
    """An HTTP error whose body cannot be read, as when the connection drops mid-body."""

    def read(self, *args, **kwargs):
        raise OSError("connection reset while reading the error body")


def test_an_error_whose_body_cannot_be_read_still_raises_a_github_error():
    err = UnreadableError(f"{API}/x", 404, "error", {}, io.BytesIO(b""))
    op = Opener(err)
    gh = GitHub("owner/repo", "tok", opener=op, sleep=lambda s: None)
    with pytest.raises(GitHubError) as exc:
        gh.get("/repos/{repo}/issues/9")
    assert str(exc.value).endswith("HTTP 404: ")
    assert exc.value.__cause__ is err
    assert len(op.requests) == 1


def test_an_http_error_carries_its_status_code():
    op = Opener(http_error(404, b'{"message": "Not Found"}'))
    gh = GitHub("owner/repo", "tok", opener=op, sleep=lambda s: None)
    with pytest.raises(GitHubError) as exc:
        gh.get("/repos/{repo}/actions/runs/1")
    assert exc.value.status == 404


def test_the_status_is_the_last_attempts_after_a_get_gives_up():
    op = Opener(http_error(429), http_error(500), http_error(503))
    gh = GitHub("owner/repo", "tok", opener=op, sleep=lambda s: None)
    with pytest.raises(GitHubError) as exc:
        gh.get("/repos/{repo}/x")
    assert exc.value.status == 503


def test_a_failure_that_is_not_an_http_response_has_no_status():
    op = Opener(urllib.error.URLError("connection refused"))
    gh = GitHub("owner/repo", "tok", opener=op, sleep=lambda s: None)
    with pytest.raises(GitHubError) as exc:
        gh.get("/repos/{repo}/x")
    assert exc.value.status is None
    paging = GitHub("owner/repo", "tok", opener=Opener(Resp(b"[]", {"Link": f'<{API}/x?page=2>; rel="next"'})), sleep=lambda s: None)
    with pytest.raises(GitHubError) as too_many:
        paging.paged("/x", limit=1)
    assert too_many.value.status is None
