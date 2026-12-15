# SPDX-License-Identifier: BSD-3-Clause AND LicenseRef-Commons-Clause
# See the LICENSE file in the project root for full license terms.

from types import SimpleNamespace

from app import dnssec as dnssec_module
from app.dnssec import DnssecCache


def test_dnssec_status_cache_is_bounded_and_evicts_least_recently_used(monkeypatch):
    monkeypatch.setattr(dnssec_module, "_MAX_ENTRIES", 2)
    cache = DnssecCache()

    cache.record("one.example", True)
    cache.record("two.example", False)
    assert cache.status("one.example") is True  # make this the most recently used entry
    cache.record("three.example", False)

    assert cache.status("two.example") is None
    assert cache.status("one.example") is True
    assert cache.status("three.example") is False
    assert len(cache._entries) == 2


def test_status_removes_expired_entry(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(dnssec_module, "time", SimpleNamespace(time=lambda: clock[0]))
    cache = DnssecCache(ttl_seconds=1)

    cache.record("expired.example", True)
    clock[0] += 2

    assert cache.status("expired.example") is None
    assert "expired.example" not in cache._entries


def test_counts_ignore_and_remove_expired_entries(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(dnssec_module, "time", SimpleNamespace(time=lambda: clock[0]))
    cache = DnssecCache(ttl_seconds=2)
    cache.record("secure.example", True)
    cache.record("insecure.example", False)

    assert cache.counts() == {"secure": 1, "insecure": 1}
    clock[0] += 3

    assert cache.counts() == {"secure": 0, "insecure": 0}
    assert not cache._entries


def test_clear_expired_prunes_only_expired_entries(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(dnssec_module, "time", SimpleNamespace(time=lambda: clock[0]))
    cache = DnssecCache(ttl_seconds=2)
    cache.record("short-lived.example", True)
    clock[0] += 1
    cache.record("still-live.example", False)
    clock[0] += 2

    cache.clear_expired()

    assert list(cache._entries) == ["still-live.example"]
