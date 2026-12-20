import pytest
from app import create_app
from database.db import db
from database.models import User, DetectionRule


@pytest.fixture
def app():
    app = create_app("testing")
    with app.app_context():
        db.create_all()
        user = User(username="admin", role="Administrator")
        user.set_password("admin")
        db.session.add(user)

        rule = DetectionRule(
            rule_name="Test Rule",
            rule_type="FAILED_LOGIN",
            threshold=5,
            time_window=60,
            severity="HIGH",
            is_enabled=True,
        )
        db.session.add(rule)
        db.session.commit()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    """A test browser that is already logged in as admin."""
    client = app.test_client()
    client.post("/login", data={"username": "admin", "password": "admin"})
    return client


def test_theme_switcher_rendered_in_navbar(client):
    """Verify that the theme switcher (sun/moon toggle button) is rendered on the page."""
    res = client.get("/")
    assert res.status_code == 200
    html = res.data.decode("utf-8")
    assert 'id="theme-toggle"' in html
    assert 'id="theme-icon"' in html
    assert 'id="theme-label"' in html
    assert 'data-theme="dark"' in html


def test_anti_flash_script_present(client):
    """Verify that an inline script in head reads localStorage to prevent theme flash."""
    res = client.get("/")
    assert res.status_code == 200
    html = res.data.decode("utf-8")
    assert "secmon_theme" in html
    assert "setAttribute" in html


def test_logout_link_shown_when_logged_in(client):
    """Verify that the top bar shows a Log out link after logging in."""
    res = client.get("/")
    assert res.status_code == 200
    html = res.data.decode("utf-8")
    assert "/logout" in html
    assert "Log out" in html


def test_sidebar_toggle_and_backdrop_present(client):
    """Verify that sidebar toggle and mobile backdrop exist for responsive collapsing."""
    res = client.get("/")
    assert res.status_code == 200
    html = res.data.decode("utf-8")
    assert 'id="sidebar-toggle"' in html
    assert 'id="sidebar-backdrop"' in html
    assert 'id="sidebar"' in html


def test_static_assets_status_ok(client):
    """Verify that custom SOC CSS and JavaScript assets load with 200 OK."""
    assets = [
        "/static/css/style.css",
        "/static/css/dashboard.css",
        "/static/js/main.js",
        "/static/js/dashboard.js",
    ]
    for asset in assets:
        res = client.get(asset)
        assert res.status_code == 200, f"Asset {asset} returned {res.status_code}"


def test_css_variables_contain_dark_and_light_themes(client):
    """Verify that style.css defines both dark (:root) and light ([data-theme=\"light\"]) variables."""
    res = client.get("/static/css/style.css")
    assert res.status_code == 200
    css = res.data.decode("utf-8")
    assert ":root" in css
    assert '[data-theme="light"]' in css
    assert "--bg-primary" in css
    assert "--bg-secondary" in css
    assert "--bg-card" in css
    assert "--text-main" in css
    assert "--accent-blue" in css
    assert "--border-color" in css


def test_all_pages_render_after_login(client):
    """Verify every main page renders for a logged-in admin."""
    pages = [
        ("/", b"AI Security Monitor"),
        ("/dashboard", b"Security Operations Center Dashboard"),
        ("/upload", b"Log Ingestion & File Upload"),
        ("/logs", b"Security Log Explorer"),
        ("/alerts", b"Security Alerts Console"),
        ("/incidents", b"Security Incident Management & History"),
        ("/ip-management", b"Suspicious IP & Blacklist Management"),
        ("/reports", b"Security Reports & Compliance Export"),
        ("/detection-rules", b"Threat Detection Rules & Engine Policies"),
        ("/settings", b"Platform Configuration & System Settings"),
    ]
    for url, expected_text in pages:
        res = client.get(url)
        assert res.status_code == 200, f"URL {url} returned status {res.status_code}"
        assert expected_text in res.data, f"URL {url} missing expected text {expected_text}"
