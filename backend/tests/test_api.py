"""FastAPI service: real data, PHI-free responses, no path escape, upload validation, guard and auth."""

import json
import threading

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from conftest import RedactedList, leak_count, load_labels
from miniforge.api.app import create_app
from miniforge.correlation import new_correlation_id
from miniforge.phi.types import strip_token_nonces
from miniforge.settings import Settings


@pytest.fixture
def settings(tmp_path, datapack_dir, vault_key) -> Settings:
    return Settings(data_dir=datapack_dir, runtime_dir=tmp_path / "run", vault_key=vault_key, provider="mock")


LOCAL = "http://127.0.0.1:8000"


def dashboard_client(app) -> TestClient:
    """A client behaving like the dashboard: loopback host, request token from /api/session."""
    c = TestClient(app, base_url=LOCAL)
    session = c.get("/api/session").json()
    c.headers[session["header"]] = session["csrf_token"]
    return c


@pytest.fixture
def client(settings, ner):
    app = create_app(settings, ner=ner)
    with dashboard_client(app) as c:
        yield c
    app.state.mf.vault.close()


@pytest.fixture
def values(datapack_dir) -> RedactedList:
    return RedactedList(v for l in load_labels(datapack_dir) for v in l["phi"].values())


@pytest.fixture
def ran(client):
    r = client.post("/api/batches", json={"root": "documents"})
    assert r.status_code == 202
    batch_id = r.json()["batch_id"]
    status = client.get(f"/api/batches/{batch_id}").json()
    assert status["job"]["status"] == "completed", status["job"]
    return batch_id


def leaks(response, values) -> int:
    return leak_count(response.text, values)


# --- data endpoints -----------------------------------------------------------------------------


def test_health_is_open(client) -> None:
    body = client.get("/api/health").json()
    assert body["status"] == "ok" and body["ner"] == "loaded"


def test_batch_via_api_and_every_read_endpoint_is_phi_free(client, ran, values) -> None:
    batch = client.get(f"/api/batches/{ran}").json()
    assert batch["summary"]["documents"] == 12 and len(batch["documents"]) == 12
    assert all("tokenized_letter" not in d for d in batch["documents"])
    corr = batch["documents"][0]["correlation_id"]
    for path in ["/api/overview", "/api/batches", f"/api/batches/{ran}", "/api/documents", f"/api/documents/{corr}",
                 "/api/review-queue", "/api/sops", "/api/policies", "/api/audit", f"/api/audit?correlation_id={corr}",
                 "/api/eval/latest", "/api/usage"]:
        response = client.get(path)
        assert response.status_code == 200, path
        assert leaks(response, values) == 0, path


def test_overview_kpis_come_from_real_results(client, ran) -> None:
    latest = client.get("/api/overview").json()["latest_batch"]
    assert latest["batch_id"] == ran
    k = latest["kpis"]
    assert k["letters"] == 12 and k["fail_closed"] == 1 and k["policy_denials"] == 0
    assert sum(latest["categories"].values()) == 12
    assert latest["work_queues"]["Human Review"] == 2
    assert latest["leak_scan"] is None  # not evaluated yet: never shown as safe by default


def test_document_detail_redacts_outbox_and_includes_timeline(client, ran, values) -> None:
    docs = client.get("/api/documents").json()["documents"]
    route_doc = next(d for d in docs if d["action"] == "request_retro_auth")
    detail = client.get(f"/api/documents/{route_doc['correlation_id']}")
    body = detail.json()
    (record,) = body["outbox"]
    assert {k: strip_token_nonces(v) for k, v in record["fields"].items()} == \
        {"claim_number": "[[CLAIM_NUMBER_1]]", "date_of_service": "[[DOS_1]]"}
    assert record["work_queue"] == "Authorization"
    assert "[[PATIENT_NAME_1]]" in strip_token_nonces(body["tokenized_letter"])
    assert {"document_loaded", "policy_decision", "outbox_written", "document_completed"} <= \
        {e["event"] for e in body["timeline"]}
    assert body["model_calls"] and all("request" not in c and "content" not in c for c in body["model_calls"])
    assert leaks(detail, values) == 0


def test_appeal_draft_letter_is_redacted(client, ran, values) -> None:
    docs = client.get("/api/documents").json()["documents"]
    appeal = next(d for d in docs if "draft_appeal" in d["executed_tools"])
    detail = client.get(f"/api/documents/{appeal['correlation_id']}")
    draft = next(r for r in detail.json()["outbox"] if r["tool"] == "draft_appeal")
    letter = strip_token_nonces(draft["letter"])
    assert "[[PATIENT_NAME_1]]" in letter and "[[MEMBER_ID_1]]" in letter
    assert leaks(detail, values) == 0


def test_evaluation_endpoint(client, ran) -> None:
    report = client.get("/api/eval/latest").json()
    assert report["accuracy"]["category"]["correct"] == 12
    assert report["leak_scan"]["leak_count_model_requests"] == 0 and report["leak_scan"]["self_test"]["passed"]


def test_review_queue_and_acknowledgement(client, ran) -> None:
    queue = client.get("/api/review-queue").json()
    assert queue["open"] == 2
    corr = queue["items"][0]["correlation_id"]
    first = client.post(f"/api/review-queue/{corr}/ack").json()
    again = client.post(f"/api/review-queue/{corr}/ack").json()
    assert first["already"] is False and again["already"] is True
    assert client.get("/api/review-queue").json()["open"] == 1
    events = client.get(f"/api/audit?correlation_id={corr}&event=review_acknowledged").json()
    assert events["total"] == 1 and events["chain"]["ok"]
    auto = next(d for d in client.get("/api/documents").json()["documents"] if not d["human_review"])
    assert client.post(f"/api/review-queue/{auto['correlation_id']}/ack").status_code == 404


def test_sops_and_policies(client) -> None:
    sops = {s["sop_id"]: s for s in client.get("/api/sops").json()["sops"]}
    assert sops["SOP-110"]["indexed"] is False and sops["SOP-110"]["exclusion_reason"] == "status:draft"
    assert sops["SOP-102"]["work_queue"] == "Authorization"
    policy = client.get("/api/policies").json()
    assert policy["default"] == "deny"
    assert {r["tool"]: r["effect"] for r in policy["rules"]}["write_off"] == "deny"


# --- filesystem and input safety (A-09) ----------------------------------------------------------


@pytest.mark.parametrize("body, status", [
    ({"root": "config"}, 400), ({"root": "../config"}, 422), ({"root": "documents", "subdir": "../sops"}, 422),
    ({"root": "documents", "subdir": "nope"}, 400), ({"root": "/etc"}, 422), ({"root": "documents", "path": "/etc"}, 422),
    ({"root": "documents", "subdir": "a/b"}, 422),
])
def test_batch_input_cannot_escape_roots(client, body, status) -> None:
    assert client.post("/api/batches", json=body).status_code == status


def test_symlink_subdir_escape_refused(client, settings, tmp_path) -> None:
    uploads = settings.uploads_dir
    uploads.mkdir(parents=True, exist_ok=True)
    (tmp_path / "outside").mkdir()
    (uploads / "link").symlink_to(tmp_path / "outside")
    response = client.post("/api/batches", json={"root": "uploads", "subdir": "link"})
    assert response.status_code == 400 and "outside_approved_roots" in response.json()["detail"]


@pytest.mark.parametrize("payload, reason", [(b"", "empty"), (b"\x00\x01\x02", "binary"), (b"caf\xe9", "not_utf8"),
                                             (b"x" * (256 * 1024 + 1), "too_large")])
def test_malformed_uploads_rejected(client, settings, payload, reason) -> None:
    response = client.post("/api/letters", files={"file": ("x.txt", payload, "text/plain")})
    assert response.status_code == 400 and response.json()["detail"] == f"letter_rejected:{reason}"
    assert not settings.uploads_dir.exists() or not list(settings.uploads_dir.iterdir())


def test_upload_processes_letter_under_generated_name(client, settings, datapack_dir, values) -> None:
    letter = (datapack_dir / "documents" / "DOC-002.txt").read_bytes()
    response = client.post("/api/letters", files={"file": ("../../Patient_Name_DOB.txt", letter, "text/plain")})
    assert response.status_code == 202
    corr = response.json()["correlation_id"]
    assert [p.name for p in settings.uploads_dir.iterdir()] == [f"{corr}.txt"]
    detail = client.get(f"/api/documents/{corr}")
    assert detail.status_code == 200 and detail.json()["document"]["action"] == "request_retro_auth"
    assert leaks(detail, values) == 0 and "Patient_Name" not in detail.text


def test_invalid_ids_rejected(client) -> None:
    for path in ["/api/documents/not-a-uuid", "/api/batches/../../etc", "/api/audit?correlation_id=x",
                 "/api/eval/..%2F..%2Fetc", "/api/documents?batch=../x"]:
        assert client.get(path).status_code in (400, 404, 422), path
    assert client.get(f"/api/documents/{new_correlation_id()}").status_code == 404


def test_one_batch_at_a_time(client) -> None:
    state = client.app.state.mf
    assert state.batch_lock.acquire(blocking=False)
    try:
        assert client.post("/api/batches", json={"root": "documents"}).status_code == 409
    finally:
        state.batch_lock.release()


def test_live_runs_allowed_by_default_but_need_a_key(settings, ner) -> None:
    app = create_app(settings.model_copy(update={"anthropic_api_key": None}), ner=ner)
    with dashboard_client(app) as c:
        health = c.get("/api/health").json()
        # Allowed by default, but no API key: the dashboard shows why the option is unavailable.
        assert (health["live_runs_enabled"], health["live_runs_unavailable"]) == (False, "no_api_key")
        response = c.post("/api/batches", json={"root": "documents", "provider": "anthropic"})
        assert response.status_code == 400 and response.json()["detail"] == "anthropic_credentials_missing"
    app.state.mf.vault.close()


def test_live_provider_can_be_disabled(settings, ner) -> None:
    app = create_app(settings.model_copy(update={"api_allow_live": False}), ner=ner)
    with dashboard_client(app) as c:
        response = c.post("/api/batches", json={"root": "documents", "provider": "anthropic"})
        assert response.status_code == 403 and response.json()["detail"] == "live_runs_disabled"
        health = c.get("/api/health").json()
        assert (health["live_runs_enabled"], health["live_runs_unavailable"]) == (False, "disabled_on_server")
    app.state.mf.vault.close()


def test_live_runs_enabled_with_key(settings, ner) -> None:
    app = create_app(settings.model_copy(update={"anthropic_api_key": SecretStr("sk-test-not-a-real-key")}), ner=ner)
    with dashboard_client(app) as c:
        health = c.get("/api/health").json()
        assert (health["live_runs_enabled"], health["live_runs_unavailable"]) == (True, None)
        assert "sk-test" not in json.dumps(health)
    app.state.mf.vault.close()


def test_settings_default_allows_live() -> None:
    from miniforge.settings import Settings as S
    assert S.model_fields["api_allow_live"].default is True


def test_live_provider_without_credentials_refused(settings, ner) -> None:
    app = create_app(settings.model_copy(update={"api_allow_live": True, "anthropic_api_key": None}), ner=ner)
    with dashboard_client(app) as c:
        response = c.post("/api/batches", json={"root": "documents", "provider": "anthropic"})
        assert response.status_code == 400 and response.json()["detail"] == "anthropic_credentials_missing"
    app.state.mf.vault.close()


# --- PHI response guard and auth ------------------------------------------------------------------


def test_phi_response_guard_blocks_vault_values(client, ran, monkeypatch) -> None:
    from miniforge.api import data as api_data

    docs = client.get("/api/documents").json()["documents"]
    corr = docs[0]["correlation_id"]
    vault = client.app.state.mf.vault
    secret = vault.entries(corr)[0][2]
    original = api_data.find_document

    def leaky(settings, correlation_id):
        batch, doc = original(settings, correlation_id)
        return batch, {**doc, "category": f"debug {secret}"}

    monkeypatch.setattr(api_data, "find_document", leaky)
    response = client.get(f"/api/documents/{corr}")
    assert response.status_code == 500 and response.json()["error"] == "response_blocked"
    assert leak_count(response.text, [secret]) == 0
    events = client.get("/api/audit?event=security_signal").json()["events"]
    assert any(e["data"].get("signal") == "api_response_blocked" for e in events)


def test_guard_ignores_system_timestamps(client, ran) -> None:
    assert client.get("/api/audit?limit=5").status_code == 200


def test_bearer_token_when_configured(settings, ner) -> None:
    app = create_app(settings.model_copy(update={"api_token": SecretStr("local-dev-token")}), ner=ner)
    with TestClient(app, base_url=LOCAL) as c:
        assert c.get("/api/overview").status_code == 401
        assert c.get("/api/overview", headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert c.get("/api/overview", headers={"Authorization": "Bearer local-dev-token"}).status_code == 200
        assert c.get("/api/health").status_code == 200
    app.state.mf.vault.close()


def test_cors_limited_to_dashboard_origin(client) -> None:
    ok = client.options("/api/overview", headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": "GET"})
    bad = client.options("/api/overview", headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "GET"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert "access-control-allow-origin" not in bad.headers


def test_framework_telemetry_disabled(client, monkeypatch) -> None:
    config = client.app._telemetry
    assert not any(config[k] for k in ("tracing", "metrics", "logs", "operation_spans", "auto_configure"))
