"""
Get a logged-in Naukri client with as few logins as possible.

Every password login is a fresh risk signal for Naukri (BotGuard, OTP, captcha), so runs
reuse the session cookies saved in config.json and only log in when they no longer work.
"""
from __future__ import annotations

import logging
import os

from src.client.naukri_client import NaukriLoginClient
from src.exceptions.exceptions import NaukriAuthError

logger = logging.getLogger(__name__)


def get_client(cfg) -> tuple[NaukriLoginClient, str]:
    """
    Return (client, how) where how is "resumed" or "login".
    Raises NaukriAuthError when the stored session is dead and no credentials are set.
    """
    session = cfg.config.get("session", {})
    if session.get("nauk_at"):
        try:
            client = NaukriLoginClient.from_browser_cookies(session["nauk_at"], session.get("nauk_rt", ""))
            if client.is_authenticated():
                return client, "resumed"
            logger.info("Stored session expired; logging in again")
        except Exception as exc:  # network trouble etc. — a fresh login is the fallback either way
            logger.warning("Could not resume stored session (%s); logging in again", exc)

    username = os.getenv("NAUKRI_USERNAME", "")
    password = os.getenv("PASSWORD", "")
    if not username or not password:
        raise NaukriAuthError("No working session and no NAUKRI_USERNAME / PASSWORD in .env")

    client = NaukriLoginClient(username, password)
    client.login()
    cfg.save_session(client.session.cookies)
    return client, "login"


def relogin(client: NaukriLoginClient, cfg) -> None:
    """Log in again on the same client (e.g. token expired mid-run) and store the new cookies."""
    if not client.username or not client.password:
        raise NaukriAuthError("Session expired and no NAUKRI_USERNAME / PASSWORD in .env to log in again")
    client.profile_id = None
    client.login()
    cfg.save_session(client.session.cookies)
