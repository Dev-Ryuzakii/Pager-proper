"""Which server this is (production or test) and the public API address it owns.

DILARION_ENV=production | test. Unset means production, because that is where
main is deployed; the test server must set DILARION_ENV=test in its .env.

Links in emails are built from here and never from the request's Host header:
a proxy can rewrite that header, and a caller can forge it to put their own
site in someone's sign-in email.
"""
import logging
import os
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

PRODUCTION = "production"
TEST = "test"

API_URLS = {
    PRODUCTION: "https://apidilarion.eibstratoc.com",
    TEST: "https://testdilarion.eibstratoc.com",
}


def environment() -> str:
    name = os.environ.get("DILARION_ENV", "").strip().lower()
    if name in ("", "production", "prod", "live"):
        return PRODUCTION
    if name in ("test", "testing", "staging"):
        return TEST
    logger.error("DILARION_ENV=%r is not 'production' or 'test'; using production", name)
    return PRODUCTION


def public_api_url() -> str:
    """This server's public API address, without a trailing slash.

    DILARION_API_URL overrides the default, except that one environment can't
    be pointed at the other's address (a copied .env used to do that).
    """
    env = environment()
    explicit = os.environ.get("DILARION_API_URL", "").strip().rstrip("/")
    if not explicit:
        return API_URLS[env]
    other = API_URLS[TEST if env == PRODUCTION else PRODUCTION]
    if urlsplit(explicit).hostname == urlsplit(other).hostname:
        logger.error("DILARION_API_URL=%s belongs to the other server, but this one is %s; using %s",
                     explicit, env, API_URLS[env])
        return API_URLS[env]
    return explicit
