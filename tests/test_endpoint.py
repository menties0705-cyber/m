import os

import pytest
import requests


BASE_URL = os.environ.get("SMARTBOOKING_TEST_BASE_URL", "http://127.0.0.1:5001").rstrip("/")


def test_sync_emails_requires_login_or_valid_session():
    try:
        response = requests.post(f"{BASE_URL}/api/sync-emails", timeout=5)
    except requests.RequestException as exc:
        pytest.skip(f"Local app server is not reachable at {BASE_URL}: {exc}")

    assert response.status_code == 401
    assert response.json()["error"] == "Unauthorized"
