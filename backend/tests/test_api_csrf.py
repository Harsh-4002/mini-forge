"""Regression tests: cross-site request forgery and DNS rebinding against the local API (P1-2).

Original defect: ``POST /api/letters`` accepted a cross-site ``multipart/form-data`` form post (a CORS
"simple request", sent without preflight) from any web page open in the operator's browser, which stored
the letter and started processing — including a paid live run when ``?provider=anthropic`` was set and
credentials were configured. CORS only hid the response; the side effect still happened.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from miniforge.api.app import create_app
from miniforge.api.request_guard import CSRF_HEADER, _host_name
from miniforge.settings import Settings

LOCAL = "http://127.0.0.1:8000"
EVIL = "http://evil.example"
LETTER = b"Plan Q\n\nPatient: Invented Person\nClaim adjustment reason code: 16\n\nMissing modifier.\n"


@pytest.fixture
def settings(tmp_path, datapack_dir, vault_key) -> Settings:
    return Settings(data_dir=datapack_dir, runtime_dir=tmp_path / "run", vault_key=vault_key, provider="mock",
                    api_allow_live=True, anthropic_api_key="sk-test-not-a-real-key")


@pytest.fixture
def app(settings, ner):
    app = create_app(settings, ner=ner)
    yield app
    app.state.mf.vault.close()


@pytest.fixture
def client(app):
    with TestClient(app, base_url=LOCAL) as c:
        yield c


@pytest.fixture
def token(client) -> str:
    return client.get("/api/session").json()["csrf_token"]


def _nothing_happened(app, settings) -> None:
    assert app.state.mf.jobs == {}
    assert not settings.uploads_dir.exists() or not any(settings.uploads_dir.iterdir())
    assert app.state.mf.batch_lock.acquire(blocking=False)
    app.state.mf.batch_lock.release()


def _refused(response, code: str, status: int = 403) -> None:
    assert response.status_code == status, response.text
    assert response.json() == {"error": "request_refused", "detail": code}


# --- the original attack ------------------------------------------------------------------------


def test_cross_site_form_upload_with_paid_provider_is_refused(app, client, settings) -> None:
    """What a hostile page's auto-submitting <form enctype=multipart/form-data> sends."""
    r = client.post("/api/letters?provider=anthropic", files={"file": ("x.txt", LETTER, "text/plain")},
                    headers={"Origin": EVIL, "Sec-Fetch-Site": "cross-site"})
    _refused(r, "origin_not_allowed")
    _nothing_happened(app, settings)
    events = client.get("/api/audit?event=security_signal").json()["events"]
    assert any(e["data"].get("signal") == "api_request_refused" for e in events)


@pytest.mark.parametrize("path, kwargs", [
    ("/api/letters", {"files": {"file": ("x.txt", LETTER, "text/plain")}}),
    ("/api/batches", {"json": {"root": "documents"}}),
    ("/api/batches", {"data": {"root": "documents"}}),  # urlencoded form post
    ("/api/review-queue/00000000-0000-4000-8000-000000000000/ack", {}),
])
@pytest.mark.parametrize("headers, code", [
    ({"Origin": EVIL}, "origin_not_allowed"),
    ({"Origin": "null"}, "origin_not_allowed"),                       # sandboxed iframe / file:// page
    ({"Origin": "http://localhost:3001"}, "origin_not_allowed"),      # another local app
    ({"Sec-Fetch-Site": "cross-site"}, "cross_site_request"),         # Origin stripped, fetch metadata present
    ({}, "csrf_token_invalid"),                                       # no Origin, no token
    ({CSRF_HEADER: "wrong"}, "csrf_token_invalid"),
    ({"Origin": "http://localhost:3000"}, "csrf_token_invalid"),      # right origin, no token
])
def test_state_changing_requests_need_origin_and_token(app, client, settings, path, kwargs, headers, code) -> None:
    _refused(client.post(path, headers=headers, **kwargs), code)
    _nothing_happened(app, settings)


def test_token_from_another_server_instance_is_refused(app, client, settings, ner) -> None:
    other = create_app(settings, ner=ner)
    try:
        with TestClient(other, base_url=LOCAL) as c:
            foreign = c.get("/api/session").json()["csrf_token"]
    finally:
        other.state.mf.vault.close()
    _refused(client.post("/api/batches", json={"root": "documents"}, headers={CSRF_HEADER: foreign}),
             "csrf_token_invalid")
    _nothing_happened(app, settings)


def test_valid_token_with_hostile_origin_is_still_refused(app, client, settings, token) -> None:
    r = client.post("/api/batches", json={"root": "documents"}, headers={CSRF_HEADER: token, "Origin": EVIL})
    _refused(r, "origin_not_allowed")
    _nothing_happened(app, settings)


# --- DNS rebinding and token disclosure ---------------------------------------------------------------


@pytest.mark.parametrize("host", ["evil.example", "evil.example:8000", "127.0.0.1.evil.example", "10.0.0.5:8000"])
def test_non_loopback_host_is_refused(app, settings, host: str) -> None:
    with TestClient(app, base_url=LOCAL) as c:
        _refused(c.get("/api/session", headers={"Host": host}), "host_not_allowed", 400)
        _refused(c.get("/api/documents", headers={"Host": host}), "host_not_allowed", 400)
    _nothing_happened(app, settings)


@pytest.mark.parametrize("header, name", [("127.0.0.1:8000", "127.0.0.1"), ("localhost", "localhost"),
                                          ("[::1]:8000", "::1"), ("LOCALHOST:3000", "localhost")])
def test_loopback_host_names(header: str, name: str) -> None:
    assert _host_name(header) == name


def test_session_token_not_readable_cross_origin(client) -> None:
    r = client.get("/api/session", headers={"Origin": EVIL})
    assert "access-control-allow-origin" not in r.headers  # the browser withholds the body from the page
    pre = client.options("/api/letters", headers={"Origin": EVIL, "Access-Control-Request-Method": "POST",
                                                  "Access-Control-Request-Headers": CSRF_HEADER})
    assert "access-control-allow-origin" not in pre.headers
    ok = client.options("/api/letters", headers={"Origin": "http://localhost:3000",
                                                 "Access-Control-Request-Method": "POST",
                                                 "Access-Control-Request-Headers": CSRF_HEADER})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:3000"


# --- the dashboard keeps working; paid runs need explicit opt-in -----------------------------------------


def test_reads_need_no_token(client) -> None:
    assert client.get("/api/overview").status_code == 200
    assert client.get("/api/health").status_code == 200


def test_dashboard_upload_works_with_token_and_origin(app, client, token) -> None:
    r = client.post("/api/letters?provider=mock", files={"file": ("x.txt", LETTER, "text/plain")},
                    headers={CSRF_HEADER: token, "Origin": "http://localhost:3000", "Sec-Fetch-Site": "same-site"})
    assert r.status_code == 202
    assert app.state.mf.jobs[r.json()["batch_id"]]["status"] in {"running", "completed"}


def test_live_runs_need_operator_opt_in(settings, ner) -> None:
    app = create_app(settings.model_copy(update={"api_allow_live": False}), ner=ner)
    try:
        with TestClient(app, base_url=LOCAL) as c:
            token = c.get("/api/session").json()["csrf_token"]
            r = c.post("/api/letters?provider=anthropic", files={"file": ("x.txt", LETTER, "text/plain")},
                       headers={CSRF_HEADER: token})
            assert r.status_code == 403 and r.json()["detail"] == "live_runs_disabled"
            _nothing_happened(app, settings)
    finally:
        app.state.mf.vault.close()


# --- configurable dashboard origin (loopback only) ---------------------------------------------------------


@pytest.mark.parametrize("value", ["http://evil.example:3000", "https://127.0.0.1:3000", "http://127.0.0.1",
                                   "*", "", "http://localhost:3000,http://10.0.0.2:3000"])
def test_dashboard_origins_must_be_loopback(tmp_path, value) -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        Settings(runtime_dir=tmp_path, api_dashboard_origins=value)


def test_custom_dashboard_origin_is_enforced(settings, ner) -> None:
    app = create_app(settings.model_copy(update={"api_dashboard_origins": "http://127.0.0.1:3101"}), ner=ner)
    try:
        with TestClient(app, base_url=LOCAL) as c:
            token = c.get("/api/session").json()["csrf_token"]
            ok = c.post("/api/batches", json={"root": "documents"},
                        headers={CSRF_HEADER: token, "Origin": "http://127.0.0.1:3101"})
            assert ok.status_code == 202
            old = c.post("/api/batches", json={"root": "documents"},
                         headers={CSRF_HEADER: token, "Origin": "http://127.0.0.1:3000"})
            assert old.status_code == 403
    finally:
        app.state.mf.vault.close()
