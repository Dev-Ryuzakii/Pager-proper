"""Meeting and guest-invite links open the production web app by default,
not the old web.dilarion.xyz host (DILARION_WEB_APP_URL moves both)."""
import os

import org_guests


def test_default_links_use_production_web_app():
    if os.environ.get("DILARION_WEB_APP_URL") or os.environ.get("GUEST_INVITE_WEB_BASE"):
        return  # configured environment; the override test covers it
    assert org_guests.INVITE_WEB_BASE == "https://web-dilarion.eibstratoc.com/guest-invite"
    import fastapi_mobile_backend_postgresql as backend
    if not os.environ.get("MEETING_LINK_BASE"):
        assert backend.MEETING_LINK_BASE == "https://web-dilarion.eibstratoc.com/meet"

