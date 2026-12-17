# SPDX-License-Identifier: BSD-3-Clause AND LicenseRef-Commons-Clause
import json

from dnslib import A, DNSRecord, RR

from app.dns_cache import DNSCache


class Config:
    def get(self, *keys, default=None):
        return {} if keys == ("dns",) else default


def test_streamed_cache_roundtrip(tmp_path):
    path = tmp_path / "cache.json"
    cache = DNSCache(Config(), path)
    cache.save()
    assert json.loads(path.read_text())["entries"] == []

    request = DNSRecord.question("example.com")
    response = request.reply()
    response.add_answer(RR("example.com", ttl=600, rdata=A("192.0.2.1")))
    for variant in ("one", "two"):
        cache.put(request, response, variant)
    cache.save()
    saved = json.loads(path.read_text())
    assert len(saved["entries"]) == 2
    saved["entries"][0]["expires_at"] = 0
    path.write_text(json.dumps(saved))
    restored = DNSCache(Config(), path)
    assert restored.get(request, "one") is None
    assert restored.get(request, "two") is not None
    assert restored.get(request, "other") is None
