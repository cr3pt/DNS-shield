# SPDX-License-Identifier: BSD-3-Clause AND LicenseRef-Commons-Clause
# See the LICENSE file in the project root for full license terms.

from app import mac_resolve as mac_resolve_module
from app.mac_resolve import MacResolver


def test_mac_resolver_starts_arp_polling_only_when_needed(monkeypatch):
    reads = []

    def fake_read():
        reads.append(True)
        return {"192.168.1.50": "AA:BB:CC:DD:EE:FF"}

    monkeypatch.setattr(mac_resolve_module, "_read_arp_table", fake_read)
    resolver = MacResolver(refresh_seconds=3600)

    assert resolver._thread is None
    assert reads == []

    try:
        assert resolver.mac_for("192.168.1.50") == "AA:BB:CC:DD:EE:FF"
        assert resolver._thread is not None
        assert reads == [True]
    finally:
        resolver.stop()


def test_explicit_start_remains_available_and_is_idempotent(monkeypatch):
    reads = []
    monkeypatch.setattr(mac_resolve_module, "_read_arp_table", lambda: reads.append(True) or {})
    resolver = MacResolver(refresh_seconds=3600)
    try:
        resolver.start()
        first_thread = resolver._thread
        resolver.start()
        assert resolver._thread is first_thread
        assert len(reads) == 1
    finally:
        resolver.stop()
