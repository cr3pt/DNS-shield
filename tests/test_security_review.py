# SPDX-License-Identifier: BSD-3-Clause AND LicenseRef-Commons-Clause
# See the LICENSE file in the project root for full license terms.

"""Fixes from the December 2026 security / data-leak review."""

import logging
import time
from unittest.mock import patch

import pytest
import requests
from fastapi.testclient import TestClient

from app.blocklist import BlocklistManager
from app.enrichment import query_shodan
from app.notifications import NotificationSender
from app.stats import Stats
from app.url_safety import check_public_url
from app.users import UserStore
from app.web.routes.auth import _safe_next_path
from app.web.server import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, create_app

OWN_IP = "192.168.1.50"
OTHER_IP = "192.168.1.99"


def _wait_for(predicate, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


class _FakeNames:
    def snapshot(self):
        return {OWN_IP: "kids-tablet", OTHER_IP: "parents-laptop"}

    def get(self, ip):
        return self.snapshot().get(ip)


class _FakeAnomaly:
    _rows = [
        {"id": 1, "client": OWN_IP, "kind": "x", "acknowledged": False},
        {"id": 2, "client": OTHER_IP, "kind": "x", "acknowledged": False},
    ]

    def check_once(self):
        return [dict(r) for r in self._rows]

    def list(self, include_acknowledged=True, limit=200):
        return [dict(r) for r in self._rows]

    def unacknowledged_count(self):
        return len(self._rows)


def _login(app, username, password):
    client = TestClient(app)
    assert client.post("/api/login", json={"username": username, "password": password}).status_code == 200
    client.headers[CSRF_HEADER_NAME] = client.cookies[CSRF_COOKIE_NAME]
    return client


@pytest.fixture
def app(config_store, tmp_path):
    config_store.mutate(lambda d: d.update({"web": {"https_enabled": False}}))
    stats = Stats(tmp_path / "stats.db", config_store, flush_interval=0.05)
    stats.record("kids.example", False, OWN_IP, "A")
    stats.record("parents.example", False, OTHER_IP, "A")
    assert _wait_for(lambda: len(stats.distinct_clients()) == 2)
    users = UserStore(config_store)
    users.ensure_default_admin()
    users.create(
        "kid",
        "kid-password-1",
        "user",
        permissions={"view_anomalies": True, "allowed_clients": [OWN_IP]},
    )
    return create_app(
        config_store,
        BlocklistManager(config_store, tmp_path / "cache"),
        stats,
        started_at=0.0,
        client_names=_FakeNames(),
        anomaly=_FakeAnomaly(),
        users=users,
        data_dir=tmp_path,
    )


@pytest.mark.parametrize("path", ["/api/stats", "/api/query-log", "/api/query-log/clients"])
def test_scoped_user_sees_only_own_device_names(app, path):
    kid = _login(app, "kid", "kid-password-1")

    names = kid.get(path).json()["client_names"]

    assert names == {OWN_IP: "kids-tablet"}


def test_admin_still_sees_every_device_name(app):
    admin = _login(app, "admin", "changeme")

    assert admin.get("/api/stats").json()["client_names"] == _FakeNames().snapshot()


def test_check_now_returns_only_anomalies_in_scope(app):
    kid = _login(app, "kid", "kid-password-1")

    found = kid.post("/api/anomalies/check-now").json()
    count = kid.get("/api/anomalies/count").json()

    assert [row["client"] for row in found] == [OWN_IP]
    assert count == {"unacknowledged": 1}


@pytest.mark.parametrize(
    "value, expected",
    [
        ("/", "/"),
        ("/stats?tab=log", "/stats?tab=log"),
        ("//evil.example", "/"),
        ("/\\evil.example", "/"),
        ("/\\/evil.example", "/"),
        ("https://evil.example", "/"),
        ("/a\r\nSet-Cookie: x=1", "/"),
        ("", "/"),
        (None, "/"),
    ],
)
def test_sso_next_only_allows_same_site_paths(value, expected):
    assert _safe_next_path(value) == expected


def test_check_public_url_rejects_carrier_grade_nat():
    # 100.64.0.0/10 (CGNAT, Tailscale) isn't is_private, but isn't public either.
    with pytest.raises(ValueError):
        check_public_url("http://100.100.100.100/list.txt")


def test_webhook_error_does_not_contain_telegram_token(config_store, caplog):
    sender = NotificationSender(config_store)
    token = "123456:SECRET-bot-token"
    error = requests.HTTPError(f"404 Client Error: Not Found for url: https://api.telegram.org/bot{token}/sendMessage")
    error.response = type("R", (), {"status_code": 404})()
    with patch("app.notifications.requests.post") as mock_post:
        mock_post.return_value.raise_for_status.side_effect = error
        with pytest.raises(RuntimeError) as excinfo:
            sender._send_webhook(
                {"type": "telegram", "telegram_bot_token": token, "telegram_chat_id": "1"}, "hi"
            )

    assert token not in str(excinfo.value)
    assert excinfo.value.__cause__ is None and excinfo.value.__suppress_context__
    assert "HTTP 404" in str(excinfo.value)


def test_webhook_connection_error_does_not_contain_url(config_store):
    sender = NotificationSender(config_store)
    url = "https://1.1.1.1/api/webhooks/1/SECRET"
    with patch("app.notifications.requests.post") as mock_post:
        mock_post.side_effect = requests.ConnectionError(f"Max retries exceeded with url: {url}")
        with pytest.raises(RuntimeError) as excinfo:
            sender._send_webhook({"type": "discord", "url": url}, "hi")

    assert "SECRET" not in str(excinfo.value)


def test_shodan_key_is_not_logged_on_network_error(caplog):
    key = "shodan-SECRET-key"
    with patch("app.enrichment._session") as mock_session:
        mock_session.get.side_effect = RuntimeError(f"failed: https://api.shodan.io/shodan/host/1.1.1.1?key={key}")
        with caplog.at_level(logging.WARNING, logger="dnsshield.enrichment"):
            result = query_shodan("1.1.1.1", key)

    assert key not in caplog.text
    assert key not in result["error"]


def test_config_history_diff_masks_secrets(config_store, tmp_path):
    from tests.test_client_groups_api import _admin_client

    client = _admin_client(config_store, tmp_path)
    config_store.mutate(
        lambda d: d.update(
            {
                "enrichment": {"virustotal_api_key": "vt-SECRET-key"},
                "notifications": {
                    "email": {"smtp_password": "smtp-SECRET"},
                    "webhooks": [{"type": "telegram", "telegram_bot_token": "tg-SECRET", "telegram_chat_id": "42"}],
                },
            }
        )
    )
    newest = client.get("/api/config-history").json()[0]["id"]

    diff = client.get(f"/api/config-history/{newest}").json()["diff"]

    assert "SECRET" not in diff
    assert "<secret " in diff
    assert "telegram_chat_id: '42'" in diff
