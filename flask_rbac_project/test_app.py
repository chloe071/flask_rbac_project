import os
import tempfile

# Use a throwaway database so tests never touch instance/users.db
os.environ["DATABASE_URL"] = "sqlite:///" + os.path.join(tempfile.mkdtemp(), "test.db")
os.environ.setdefault("API_TOKEN", "test-token")

import pytest
from app import app, db
from flask_login import current_user

@pytest.fixture
def client():
    app.config['TESTING'] = True
    app.config['WTF_CSRF_ENABLED'] = False

    with app.test_client() as client:
        with app.app_context():
            db.create_all()
            # Insert roles upfront
            from app import Role
            for role_name in ['lead', 'analyst', 'observer']:
                if not Role.query.filter_by(name=role_name).first():
                    db.session.add(Role(name=role_name))
            db.session.commit()
        yield client
        with app.app_context():
            db.drop_all()

@pytest.fixture
def logged_in_client(client):
    # Register as analyst, then promote to lead the way an operator would
    client.post('/register', data={'username': 'admin', 'password': 'adminpass', 'role': 'analyst'})
    result = app.test_cli_runner().invoke(args=['make-lead', 'admin'])
    assert 'is now a lead' in result.output
    rv = client.post('/login', data={'username': 'admin', 'password': 'adminpass'}, follow_redirects=True)
    assert rv.status_code == 200
    yield client

@pytest.fixture
def logged_in_analyst_client(client):
    # Register and login analyst
    client.post('/register', data={'username': 'analyst_user', 'password': 'analystpass', 'role': 'analyst'})
    rv = client.post('/login', data={'username': 'analyst_user', 'password': 'analystpass'}, follow_redirects=True)
    assert rv.status_code == 200
    yield client

@pytest.fixture
def logged_in_observer_client(client):
    # Register and login observer
    client.post('/register', data={'username': 'observer_user', 'password': 'observerpass', 'role': 'observer'})
    rv = client.post('/login', data={'username': 'observer_user', 'password': 'observerpass'}, follow_redirects=True)
    assert rv.status_code == 200
    yield client

def test_public_routes(client):
    public_routes = [
        ('GET', '/'),
        ('GET', '/login'),
        ('GET', '/register'),
    ]
    for method, url, *data in public_routes:
        if method == 'GET':
            resp = client.get(url)
        elif method == 'POST':
            resp = client.post(url, data=data[0] if data else {})
        else:
            continue
        assert resp.status_code in [200, 201, 302], f"Failed on {method} {url}"

def test_lead_protected_routes(logged_in_client):
    lead_routes = [
        ('GET', '/dashboard'),
        ('GET', '/lead-dashboard'),
        ('GET', '/scenarios'),
        ('POST', '/scenarios', {"name": "Test Scenario", "description": "Sample"}),
        # Add other lead/admin routes here...
    ]
    for method, url, *data in lead_routes:
        if method == 'GET':
            resp = logged_in_client.get(url)
        elif method == 'POST':
            resp = logged_in_client.post(url, json=data[0] if data else {})
        else:
            continue
        assert resp.status_code in [200, 201, 302], f"Failed on {method} {url}"

def test_analyst_protected_routes(logged_in_analyst_client):
    analyst_routes = [
        ('GET', '/dashboard'),
        ('GET', '/analyst-dashboard'),
        # Add other analyst-restricted routes here...
    ]
    for method, url, *data in analyst_routes:
        if method == 'GET':
            resp = logged_in_analyst_client.get(url)
        elif method == 'POST':
            resp = logged_in_analyst_client.post(url, data=data[0] if data else {})
        else:
            continue
        assert resp.status_code in [200, 201, 302], f"Failed on {method} {url}"

def test_observer_protected_routes(logged_in_observer_client):
    observer_routes = [
        ('GET', '/dashboard'),
        ('GET', '/observer-dashboard'),
        # Add other observer-restricted routes here...
    ]
    for method, url, *data in observer_routes:
        if method == 'GET':
            resp = logged_in_observer_client.get(url)
        elif method == 'POST':
            resp = logged_in_observer_client.post(url, data=data[0] if data else {})
        else:
            continue
        assert resp.status_code in [200, 201, 302], f"Failed on {method} {url}"


# ---------- Security regression tests ----------

def test_cannot_self_register_as_lead(client):
    client.post('/register', data={'username': 'sneaky', 'password': 'sneakypass', 'role': 'lead'})
    rv = client.post('/login', data={'username': 'sneaky', 'password': 'sneakypass'})
    assert rv.status_code == 302 and '/login' in rv.headers['Location']  # account was never created


def test_analyst_cannot_open_lead_dashboard(logged_in_analyst_client):
    assert logged_in_analyst_client.get('/lead-dashboard').status_code == 403


def test_analyst_cannot_create_scenario(logged_in_analyst_client):
    rv = logged_in_analyst_client.post('/scenarios', json={'name': 'x'})
    assert rv.status_code == 403


def test_analyst_cannot_open_secure_lead_chat(logged_in_analyst_client):
    assert logged_in_analyst_client.get('/chat/lead').status_code == 403


def test_analyst_cannot_read_lead_messages(logged_in_analyst_client):
    assert logged_in_analyst_client.get('/communications/lead').status_code == 403


def test_anonymous_redirected_from_dashboard(client):
    rv = client.get('/dashboard')
    assert rv.status_code == 302 and '/login' in rv.headers['Location']


def test_api_rejects_missing_or_wrong_token(client):
    assert client.post('/api/scenario', json={'name': 'x'}).status_code == 401
    rv = client.post('/api/scenario', json={'name': 'x'}, headers={'X-API-Token': 'wrong'})
    assert rv.status_code == 401


def test_api_accepts_valid_token(client):
    rv = client.post('/api/scenario', json={'name': 'api-made'}, headers={'X-API-Token': 'test-token'})
    assert rv.status_code == 201


# ---------- Scenario feature tests ----------

@pytest.fixture
def scenario_id(client):
    from app import Inject, Scenario, ScenarioPath
    with app.app_context():
        first, second = Scenario(name="Outbreak"), Scenario(name="Recovery")
        db.session.add_all([first, second])
        db.session.flush()
        db.session.add_all([
            ScenarioPath(scenario_id=first.id, description="done", condition="containment_logged",
                         next_scenario_id=second.id),
            Inject(scenario_id=first.id, time_offset_seconds=0, message="Alert", event_type="alert"),
        ])
        db.session.commit()
        return first.id


def log(client, scenario_id, action_type="containment", details="Unplugged the laptop"):
    return client.post(f"/dashboard/{scenario_id}/log_action",
                       json={"action_type": action_type, "details": details})


def test_logging_containment_awards_badge_once(logged_in_analyst_client, scenario_id):
    c = logged_in_analyst_client
    assert log(c, scenario_id).get_json()["new_badges"] == ["Quick Containment"]
    assert log(c, scenario_id).get_json()["new_badges"] == []
    assert b"Quick Containment" in c.get("/badges").data


def test_observer_cannot_log_actions(logged_in_observer_client, scenario_id):
    assert log(logged_in_observer_client, scenario_id).status_code == 403


def test_logging_to_missing_scenario_is_404(logged_in_analyst_client):
    assert log(logged_in_analyst_client, 999).status_code == 404


def test_scenario_pages_and_analysis_load(logged_in_analyst_client, scenario_id):
    c = logged_in_analyst_client
    log(c, scenario_id)
    for url in ("/dashboard", "/scenarios/view", f"/scenarios/{scenario_id}",
                f"/scenarios/{scenario_id}/replay", f"/analysis/{scenario_id}"):
        assert c.get(url).status_code == 200, url
    assert c.get(f"/analysis/{scenario_id}/data").get_json()["user_actions"] == {"analyst_user": 1}


def test_replay_does_not_run_logged_text_as_code(logged_in_analyst_client, scenario_id):
    c = logged_in_analyst_client
    log(c, scenario_id, details="</script><script>alert('x')</script>")
    assert b"</script><script>alert" not in c.get(f"/scenarios/{scenario_id}/replay").data


def test_branch_moves_on_only_after_containment(logged_in_analyst_client, scenario_id):
    c = logged_in_analyst_client
    assert c.get(f"/scenarios/{scenario_id}/branch").headers["Location"].endswith(f"/scenarios/{scenario_id}")
    log(c, scenario_id)
    rv = c.get(f"/scenarios/{scenario_id}/branch", follow_redirects=True)
    assert rv.status_code == 200 and b"<h2 class=\"mt-4\">Recovery" in rv.data


def test_due_injects_accept_browser_time_format(logged_in_analyst_client, scenario_id):
    rv = logged_in_analyst_client.get(f"/scenarios/{scenario_id}/injects/due?start_time=2026-01-01T00:00:00.000Z")
    assert rv.status_code == 200 and len(rv.get_json()) == 1


def test_report_lists_actions_and_is_lead_only(logged_in_client, scenario_id):
    log(logged_in_client, scenario_id)
    assert b"Unplugged the laptop" in logged_in_client.get(f"/admin/report/{scenario_id}").data
    logged_in_client.get("/logout")
    logged_in_client.post('/register', data={'username': 'a2', 'password': 'analystpass', 'role': 'analyst'})
    logged_in_client.post('/login', data={'username': 'a2', 'password': 'analystpass'})
    assert logged_in_client.get(f"/admin/report/{scenario_id}").status_code == 403


def test_pdf_explains_when_service_is_off(logged_in_client, scenario_id, monkeypatch):
    monkeypatch.setattr("app.PDF_SERVICE_URL", "http://127.0.0.1:9/generate-pdf")
    rv = logged_in_client.get(f"/admin/report/{scenario_id}/pdf", follow_redirects=True)
    assert rv.status_code == 200 and b"PDF service" in rv.data


def test_threat_feed_works_without_api_key(logged_in_analyst_client, monkeypatch):
    monkeypatch.setattr("app.NEWS_API_KEY", None)
    assert len(logged_in_analyst_client.get("/threat_feed").get_json()) == 5


def test_lead_chat_is_readable_but_stored_encrypted(logged_in_client):
    from app import Message, socketio
    sock = socketio.test_client(app, namespace="/secure", flask_test_client=logged_in_client)
    sock.emit("join", {"room": "lead_room"}, namespace="/secure")
    sock.emit("send_message", {"room": "lead_room", "message": "top secret"}, namespace="/secure")
    received = [e["args"][0] for e in sock.get_received("/secure") if e["name"] == "receive_message"]
    assert received[0]["message"] == "top secret"
    with app.app_context():
        assert "top secret" not in Message.query.one().content
    assert logged_in_client.get("/communications/lead").get_json()[0]["content"] == "top secret"


def test_analyst_cannot_connect_to_secure_socket(logged_in_analyst_client):
    from app import socketio
    sock = socketio.test_client(app, namespace="/secure", flask_test_client=logged_in_analyst_client)
    assert not sock.is_connected("/secure")
