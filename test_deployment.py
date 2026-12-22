"""Sign-in emails link to the server's own public address."""
import asyncio

import pytest

import deployment
import fastapi_mobile_backend_postgresql as backend
from test_login_approval import env, login  # noqa: F401  (env is a fixture)

PROD = "https://apidilarion.eibstratoc.com"
TEST = "https://testdilarion.eibstratoc.com"


@pytest.mark.parametrize("name, override, expected", [
    ("", "", PROD),
    ("production", "", PROD),
    ("typo", "", PROD),
    ("test", "", TEST),
    ("", TEST + "/", PROD),       # test .env copied to production
    ("test", PROD, TEST),
    ("production", "https://api.example.com/", "https://api.example.com"),
])
def test_public_api_url(monkeypatch, name, override, expected):
    monkeypatch.setenv("DILARION_ENV", name)
    monkeypatch.setenv("DILARION_API_URL", override)
    assert deployment.public_api_url() == expected


def test_health_reports_environment(monkeypatch):
    monkeypatch.setenv("DILARION_ENV", "test")
    assert asyncio.run(backend.health_check())["environment"] == "test"


@pytest.mark.parametrize("header", ["host", "x-forwarded-host"])
def test_sign_in_email_ignores_request_host(env, header):  # noqa: F811
    env.monkeypatch.delenv("DILARION_ENV", raising=False)
    env.monkeypatch.delenv("DILARION_API_URL", raising=False)
    env.user.email = "ada@example.com"
    env.db.commit()
    login(env, "phone-1")
    # The mailer is captured at install time, so watch the link it is handed.
    links = []
    start = backend._start_login_request
    cells = dict(zip(start.__code__.co_freevars, start.__closure__))
    original = cells["email_request"].cell_contents

    async def capture(user, row, link):
        links.append(link)

    cells["email_request"].cell_contents = capture
    try:
        env.client.headers[header] = "testdilarion.eibstratoc.com"
        assert login(env, "web-1", name="Dilarion Drive (web)", platform="web").status_code == 202
    finally:
        cells["email_request"].cell_contents = original
    assert len(links) == 1
    assert links[0].startswith(f"{PROD}/auth/login-requests/email/")
