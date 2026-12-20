import pytest
from app import create_app
from database.db import db
from database.models import AuditLog, User


@pytest.fixture
def app():
    app = create_app("testing")
    with app.app_context():
        db.create_all()
        # Test user (only exists in the temporary test database)
        user = User(username="admin", role="Administrator")
        user.set_password("admin")
        db.session.add(user)
        db.session.commit()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


def login(client, username="admin", password="admin", **kwargs):
    return client.post("/login", data={"username": username, "password": password}, **kwargs)


PROTECTED_PAGES = [
    "/",
    "/dashboard",
    "/upload",
    "/logs",
    "/alerts",
    "/incidents",
    "/ip-management",
    "/reports",
    "/settings",
    "/detection-rules",
]


def test_pages_redirect_to_login_when_not_logged_in(client):
    """Every page must send a visitor who is not logged in to the login page."""
    for page in PROTECTED_PAGES:
        res = client.get(page, follow_redirects=False)
        assert res.status_code == 302, f"{page} did not redirect"
        assert "/login" in res.headers["Location"], f"{page} did not go to /login"


def test_api_returns_401_when_not_logged_in(client):
    """Dashboard chart APIs must return 401 (not data) when not logged in."""
    res = client.get("/api/statistics")
    assert res.status_code == 401
    assert res.get_json() == {"error": "Login required"}


def test_login_page_shows_form(client):
    """The login page must show the username and password fields."""
    res = client.get("/login")
    assert res.status_code == 200
    html = res.data.decode("utf-8")
    assert 'name="username"' in html
    assert 'type="password"' in html
    # The old demo password hint must be gone
    assert "Password: <b>admin</b>" not in html


def test_login_with_correct_password(client, app):
    res = login(client, follow_redirects=False)
    assert res.status_code == 302
    assert res.headers["Location"].endswith("/dashboard") or res.headers["Location"].endswith("/")

    res = client.get("/dashboard")
    assert res.status_code == 200
    assert b"Security Operations Center Dashboard" in res.data

    with app.app_context():
        assert AuditLog.query.filter_by(action="LOGIN_SUCCESS").count() == 1


def test_login_with_wrong_password(client, app):
    res = login(client, password="wrong-password")
    assert res.status_code == 200
    assert b"Invalid username or password." in res.data

    # Still not logged in
    res = client.get("/dashboard", follow_redirects=False)
    assert res.status_code == 302

    with app.app_context():
        assert AuditLog.query.filter_by(action="LOGIN_FAILED").count() == 1


def test_login_with_unknown_user(client):
    res = login(client, username="nobody", password="admin")
    assert b"Invalid username or password." in res.data


def test_logout(client):
    login(client)
    res = client.get("/logout", follow_redirects=False)
    assert res.status_code == 302
    assert "/login" in res.headers["Location"]

    # After logout the dashboard is locked again
    res = client.get("/dashboard", follow_redirects=False)
    assert res.status_code == 302


def test_login_goes_back_to_requested_page(client):
    """If you open /alerts before logging in, you land on /alerts after logging in."""
    res = client.post("/login?next=/alerts", data={"username": "admin", "password": "admin"})
    assert res.headers["Location"] == "/alerts"


def test_login_ignores_outside_next_url(client):
    """A "next" link to another website must be ignored (open redirect protection)."""
    res = client.post("/login?next=https://evil.example.com",
                      data={"username": "admin", "password": "admin"})
    assert "evil.example.com" not in res.headers["Location"]
