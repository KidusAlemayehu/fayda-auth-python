import logging
from typing import Optional

import requests

from ..exceptions import FaydaAuthError
from .verification import TokenVerifier


def fetch_user_info_from_fayda(
    access_token: str,
    user_info_url: str,
    session: Optional[requests.Session] = None,
    verifier: Optional[TokenVerifier] = None,
    expected_subject: Optional[str] = None,
) -> dict:
    """Fetch and verify the signed userinfo JWT from eSignet."""
    if verifier is None:
        raise FaydaAuthError("Token verifier is not configured", 500)
    http = session or requests
    response = http.get(
        user_info_url,
        headers={"Authorization": f"Bearer {access_token}"},
        verify=True,
    )
def fetch_user_info_from_fayda(access_token: str, user_info_url: str, session: requests.Session = None) -> dict:
    http = session or requests
    response = http.get(user_info_url, headers={"Authorization": f"Bearer {access_token}"}, verify=True)
    if response.status_code != 200:
        logging.error("User info request failed: %s", response.status_code)
        raise Exception(f"Unexpected status code: {response.status_code}")

    return verifier.verify_userinfo(response.text, expected_subject)
