# SPDX-License-Identifier: BSD-3-Clause AND LicenseRef-Commons-Clause
from dnslib import A, RR, DNSRecord

from app.dns_cache import DNSCache


class Config:
    def __init__(self, capacity):
        self.dns = {"cache_max_entries": capacity}

    def get(self, *keys, default=None):
        return self.dns if keys == ("dns",) else self.dns.get(keys[-1], default)


def test_restore_respects_reduced_capacity_and_lru(tmp_path):
    path = tmp_path / "cache.json"
    cache = DNSCache(Config(3), path)
    request = DNSRecord.question("example.com")
    response = request.reply()
    response.add_answer(RR("example.com", ttl=600, rdata=A("192.0.2.1")))
    for variant in ("first", "second", "third"):
        cache.put(request, response, variant)
    assert cache.get(request, "first") is not None
    cache.save()

    restored = DNSCache(Config(2), path)
    assert restored.stats()["entries"] == 2
    assert restored.get(request, "second") is None
    assert restored.get(request, "third") is not None
    assert restored.get(request, "first") is not None

    empty = DNSCache(Config(0), path)
    assert empty.stats()["entries"] == 0
