# SPDX-License-Identifier: BSD-3-Clause AND LicenseRef-Commons-Clause
# See the LICENSE file in the project root for full license terms.

import random
import threading

from dnslib import CNAME, EDNS0, QTYPE, RCODE, RR, RRSIG, A, DNSRecord

from app import dns_server
from app.blocklist import BlocklistManager
from app.dns_cache import DNSCache
from app.dns_server import FilteringResolver
from app.dnssec import DnssecCache


class _NullStats:
    def record(self, *args, **kwargs):
        pass


class _FakeHandler:
    def __init__(self, client_ip: str):
        self.client_address = (client_ip, 53535)


def _resolver(config_store, tmp_path, cache=None, dnssec_cache=None):
    blocklist = BlocklistManager(config_store, tmp_path / "cache")
    return FilteringResolver(blocklist, _NullStats(), config_store, cache=cache, dnssec_cache=dnssec_cache)


def _cname_response(qname: str, cname_target: str, final_ip: str = "1.2.3.4") -> bytes:
    request = DNSRecord.question(qname, qtype="A")
    reply = request.reply()
    reply.add_answer(RR(qname, QTYPE.CNAME, rdata=CNAME(cname_target), ttl=60))
    reply.add_answer(RR(cname_target, QTYPE.A, rdata=A(final_ip), ttl=60))
    return reply.pack()


def test_cname_cloaking_blocks_when_target_is_denylisted(config_store, tmp_path, monkeypatch):
    config_store.mutate(lambda d: d.update({"denylist": ["adnetwork.example"]}))
    resolver = _resolver(config_store, tmp_path)

    packed = _cname_response("innocent.example.com", "tracker.adnetwork.example")
    monkeypatch.setattr(dns_server.upstream_transport, "forward", lambda data, upstream, timeout: packed)

    request = DNSRecord.question("innocent.example.com", qtype="A")
    response = resolver.resolve(request, None)

    assert response.header.rcode == RCODE.NXDOMAIN


def test_cname_cloaking_leaves_unlisted_targets_alone(config_store, tmp_path, monkeypatch):
    resolver = _resolver(config_store, tmp_path)

    packed = _cname_response("shop.example.com", "cdn.example.net")
    monkeypatch.setattr(dns_server.upstream_transport, "forward", lambda data, upstream, timeout: packed)

    request = DNSRecord.question("shop.example.com", qtype="A")
    response = resolver.resolve(request, None)

    assert response.header.rcode == RCODE.NOERROR
    assert any(rr.rtype == QTYPE.A for rr in response.rr)


def _plain_response(qname: str, ip: str = "5.6.7.8", ttl: int = 60) -> bytes:
    request = DNSRecord.question(qname, qtype="A")
    reply = request.reply()
    reply.add_answer(RR(qname, QTYPE.A, rdata=A(ip), ttl=ttl))
    return reply.pack()


def test_serve_stale_on_upstream_failure(config_store, tmp_path, monkeypatch):
    cache = DNSCache(config_store)
    resolver = _resolver(config_store, tmp_path, cache=cache)

    request = DNSRecord.question("stale.example.com", qtype="A")
    cache.put(request, DNSRecord.parse(_plain_response("stale.example.com", ttl=1)))

    import time as time_module

    real_time = time_module.time
    monkeypatch.setattr(dns_server.time, "time", lambda: real_time() + 5)

    def always_fails(data, upstream, timeout):
        raise ConnectionError("upstream unreachable")

    monkeypatch.setattr(dns_server.upstream_transport, "forward", always_fails)

    response = resolver.resolve(DNSRecord.question("stale.example.com", qtype="A"), None)

    assert response.header.rcode == RCODE.NOERROR
    assert any(str(rr.rdata) == "5.6.7.8" for rr in response.rr)


def test_serve_stale_disabled_returns_servfail(config_store, tmp_path, monkeypatch):
    config_store.mutate(lambda d: d.setdefault("dns", {}).update({"cache_serve_stale_enabled": False}))
    cache = DNSCache(config_store)
    resolver = _resolver(config_store, tmp_path, cache=cache)

    request = DNSRecord.question("stale2.example.com", qtype="A")
    cache.put(request, DNSRecord.parse(_plain_response("stale2.example.com", ttl=1)))

    import time as time_module

    real_time = time_module.time
    monkeypatch.setattr(dns_server.time, "time", lambda: real_time() + 5)

    def always_fails(data, upstream, timeout):
        raise ConnectionError("upstream unreachable")

    monkeypatch.setattr(dns_server.upstream_transport, "forward", always_fails)

    response = resolver.resolve(DNSRecord.question("stale2.example.com", qtype="A"), None)

    assert response.header.rcode == RCODE.SERVFAIL


def test_prefetch_refreshes_hot_near_expiry_entries(config_store, tmp_path, monkeypatch):
    config_store.mutate(
        lambda d: d.setdefault("dns", {}).update(
            {"cache_prefetch_enabled": True, "cache_prefetch_before_expiry_seconds": 3600, "cache_prefetch_min_hits": 1}
        )
    )
    cache = DNSCache(config_store)
    resolver = _resolver(config_store, tmp_path, cache=cache)

    request = DNSRecord.question("hot.example.com", qtype="A")
    cache.put(request, DNSRecord.parse(_plain_response("hot.example.com", ip="1.1.1.1", ttl=60)))
    cache.get(request)

    fresh = _plain_response("hot.example.com", ip="9.9.9.9", ttl=60)
    monkeypatch.setattr(dns_server.upstream_transport, "forward", lambda data, upstream, timeout: fresh)

    resolver.maintain_cache()

    import time as time_module

    for _ in range(50):
        if not cache.expiring_soon(3600, 1):
            break
        time_module.sleep(0.02)

    refreshed = cache.get(request)
    assert any(str(rr.rdata) == "9.9.9.9" for rr in refreshed.rr)


def test_random_strategy_shuffles_upstreams(config_store, tmp_path, monkeypatch):
    config_store.mutate(
        lambda d: d.setdefault("dns", {}).update(
            {"upstream_strategy": "random", "upstreams": ["1.1.1.1:53", "9.9.9.9:53", "8.8.8.8:53"]}
        )
    )
    resolver = _resolver(config_store, tmp_path)

    called_with = []
    real_shuffle = random.shuffle

    def spy_shuffle(seq):
        called_with.append(list(seq))
        real_shuffle(seq)

    monkeypatch.setattr(dns_server.random, "shuffle", spy_shuffle)
    monkeypatch.setattr(
        dns_server.upstream_transport, "forward", lambda data, upstream, timeout: _plain_response("x.example.com")
    )

    resolver.resolve(DNSRecord.question("x.example.com", qtype="A"), None)

    assert len(called_with) == 1
    assert sorted(called_with[0]) == ["1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"]


def test_case_randomization_scrambles_outgoing_qname(config_store, tmp_path, monkeypatch):
    config_store.mutate(lambda d: d.setdefault("dns", {}).update({"query_case_randomization_enabled": True}))
    resolver = _resolver(config_store, tmp_path)

    request = DNSRecord.question("verification.example.com", qtype="A")
    seen_qnames = set()
    for _ in range(20):
        seen_qnames.add(str(resolver._prepare_upstream_query(request).q.qname))

    assert len(seen_qnames) > 1
    assert all(q.lower() == "verification.example.com." for q in seen_qnames)


def test_case_randomized_upstream_echo_does_not_leak_into_client_response(config_store, tmp_path, monkeypatch):
    config_store.mutate(lambda d: d.setdefault("dns", {}).update({"query_case_randomization_enabled": True}))
    resolver = _resolver(config_store, tmp_path)

    def fake_forward(data, upstream, timeout):
        outgoing = DNSRecord.parse(data)
        reply = outgoing.reply()
        reply.add_answer(RR(outgoing.q.qname, QTYPE.A, rdata=A("9.8.7.6"), ttl=60))
        return reply.pack()

    monkeypatch.setattr(dns_server.upstream_transport, "forward", fake_forward)

    request = DNSRecord.question("registry.ollama.ai", qtype="A")
    response = resolver.resolve(request, None)

    assert str(response.q.qname) == "registry.ollama.ai."
    assert str(response.rr[0].rname) == "registry.ollama.ai."


def test_case_restoration_does_not_touch_cname_target_owner_name(config_store, tmp_path, monkeypatch):
    config_store.mutate(lambda d: d.setdefault("dns", {}).update({"query_case_randomization_enabled": True}))
    resolver = _resolver(config_store, tmp_path)

    def fake_forward(data, upstream, timeout):
        outgoing = DNSRecord.parse(data)
        reply = outgoing.reply()
        reply.add_answer(RR(outgoing.q.qname, QTYPE.CNAME, rdata=CNAME("BaCkEnD.example.net"), ttl=60))
        reply.add_answer(RR("BaCkEnD.example.net", QTYPE.A, rdata=A("9.8.7.6"), ttl=60))
        return reply.pack()

    monkeypatch.setattr(dns_server.upstream_transport, "forward", fake_forward)

    request = DNSRecord.question("shop.example.com", qtype="A")
    response = resolver.resolve(request, None)

    assert str(response.q.qname) == "shop.example.com."
    assert str(response.rr[0].rname) == "shop.example.com."
    assert str(response.rr[1].rname) == "BaCkEnD.example.net."


def _dnssec_answer(qname: str, ip: str = "9.8.7.6", echo_opt: bool = True) -> bytes:
    request = DNSRecord.question(qname, qtype="A")
    reply = request.reply()
    reply.header.aa = 1
    reply.header.ad = 1
    reply.add_answer(RR(qname, QTYPE.A, rdata=A(ip), ttl=60))
    sig = RRSIG(QTYPE.A, 8, 2, 60, 1893456000, 1577836800, 12345, qname, b"\x00" * 16)
    reply.add_answer(RR(qname, QTYPE.RRSIG, rdata=sig, ttl=60))
    if echo_opt:
        reply.add_ar(EDNS0(flags="do", udp_len=1232))
    return reply.pack()


def test_dnssec_data_stripped_when_client_did_not_request_it(config_store, tmp_path, monkeypatch):
    config_store.mutate(lambda d: d.setdefault("dns", {}).update({"dnssec_enabled": True}))
    resolver = _resolver(config_store, tmp_path, dnssec_cache=DnssecCache())

    monkeypatch.setattr(
        dns_server.upstream_transport, "forward", lambda data, upstream, timeout: _dnssec_answer("plain.example.com")
    )

    request = DNSRecord.question("plain.example.com", qtype="A")
    response = resolver.resolve(request, None)

    assert [rr.rtype for rr in response.rr] == [QTYPE.A]
    assert not any(rr.rtype == QTYPE.OPT for rr in response.ar)
    assert response.header.ad == 0
    assert response.header.aa == 0


def test_dnssec_data_kept_when_client_requested_it(config_store, tmp_path, monkeypatch):
    config_store.mutate(lambda d: d.setdefault("dns", {}).update({"dnssec_enabled": True}))
    resolver = _resolver(config_store, tmp_path, dnssec_cache=DnssecCache())

    monkeypatch.setattr(
        dns_server.upstream_transport, "forward", lambda data, upstream, timeout: _dnssec_answer("signed.example.com")
    )

    request = DNSRecord.question("signed.example.com", qtype="A")
    request.add_ar(EDNS0(flags="do", udp_len=1232))
    response = resolver.resolve(request, None)

    assert QTYPE.RRSIG in [rr.rtype for rr in response.rr]
    assert response.header.ad == 1
    assert response.header.aa == 0


def test_forwarded_response_is_never_marked_authoritative(config_store, tmp_path, monkeypatch):
    resolver = _resolver(config_store, tmp_path)

    def fake_forward(data, upstream, timeout):
        outgoing = DNSRecord.parse(data)
        reply = outgoing.reply()
        reply.header.aa = 1
        reply.add_answer(RR(outgoing.q.qname, QTYPE.A, rdata=A("1.2.3.4"), ttl=60))
        return reply.pack()

    monkeypatch.setattr(dns_server.upstream_transport, "forward", fake_forward)

    request = DNSRecord.question("plain.example.com", qtype="A")
    response = resolver.resolve(request, None)

    assert response.header.aa == 0


def test_query_acl_refuses_public_client_by_default(config_store, tmp_path, monkeypatch):
    resolver = _resolver(config_store, tmp_path)
    monkeypatch.setattr(
        dns_server.upstream_transport, "forward", lambda data, upstream, timeout: _plain_response("public.example.com")
    )

    request = DNSRecord.question("public.example.com", qtype="A")
    response = resolver.resolve(request, _FakeHandler("203.0.113.7"))

    assert response.header.rcode == RCODE.REFUSED
    assert not response.rr


def test_query_acl_allows_private_client_by_default(config_store, tmp_path, monkeypatch):
    resolver = _resolver(config_store, tmp_path)
    monkeypatch.setattr(
        dns_server.upstream_transport, "forward", lambda data, upstream, timeout: _plain_response("lan.example.com")
    )

    request = DNSRecord.question("lan.example.com", qtype="A")
    response = resolver.resolve(request, _FakeHandler("192.168.1.50"))

    assert response.header.rcode == RCODE.NOERROR
    assert any(rr.rtype == QTYPE.A for rr in response.rr)


def test_query_acl_allows_extra_configured_network(config_store, tmp_path, monkeypatch):
    config_store.mutate(
        lambda d: d.setdefault("dns", {}).update({"query_acl_extra_networks": ["203.0.113.0/24"]})
    )
    resolver = _resolver(config_store, tmp_path)
    monkeypatch.setattr(
        dns_server.upstream_transport, "forward", lambda data, upstream, timeout: _plain_response("vpn.example.com")
    )

    request = DNSRecord.question("vpn.example.com", qtype="A")
    response = resolver.resolve(request, _FakeHandler("203.0.113.7"))

    assert response.header.rcode == RCODE.NOERROR


def test_query_acl_disabled_allows_any_client(config_store, tmp_path, monkeypatch):
    config_store.mutate(lambda d: d.setdefault("dns", {}).update({"query_acl_enabled": False}))
    resolver = _resolver(config_store, tmp_path)
    monkeypatch.setattr(
        dns_server.upstream_transport, "forward", lambda data, upstream, timeout: _plain_response("open.example.com")
    )

    request = DNSRecord.question("open.example.com", qtype="A")
    response = resolver.resolve(request, _FakeHandler("203.0.113.7"))

    assert response.header.rcode == RCODE.NOERROR


def test_query_acl_allows_when_handler_is_none(config_store, tmp_path, monkeypatch):
    resolver = _resolver(config_store, tmp_path)
    monkeypatch.setattr(
        dns_server.upstream_transport, "forward", lambda data, upstream, timeout: _plain_response("internal.example.com")
    )

    request = DNSRecord.question("internal.example.com", qtype="A")
    response = resolver.resolve(request, None)

    assert response.header.rcode == RCODE.NOERROR


def test_dns_rebinding_blocked_by_default(config_store, tmp_path, monkeypatch):
    resolver = _resolver(config_store, tmp_path)
    monkeypatch.setattr(
        dns_server.upstream_transport, "forward", lambda data, upstream, timeout: _plain_response("localtest.me", "127.0.0.1")
    )

    request = DNSRecord.question("localtest.me", qtype="A")
    response = resolver.resolve(request, _FakeHandler("10.0.0.5"))

    assert response.header.rcode == RCODE.NXDOMAIN
    assert not any(rr.rtype == QTYPE.A for rr in response.rr)



def test_query_acl_reads_dns_settings_once(config_store, tmp_path):
    class _CountingConfig:
        def __init__(self, wrapped):
            self.wrapped = wrapped
            self.dns_reads = 0

        def get(self, *keys, default=None):
            if keys == ("dns",):
                self.dns_reads += 1
            return self.wrapped.get(*keys, default=default)

    config = _CountingConfig(config_store)
    resolver = FilteringResolver(None, None, config)

    assert resolver._query_allowed("203.0.113.25") is False
    assert config.dns_reads == 1



def test_cache_maintenance_interval_is_longer_when_prefetch_is_disabled(config_store):
    assert dns_server.cache_maintenance_interval(config_store) == 30.0

    config_store.mutate(
        lambda d: d.setdefault("dns", {}).update(
            {"cache_prefetch_enabled": True, "cache_prefetch_before_expiry_seconds": 10}
        )
    )
    assert dns_server.cache_maintenance_interval(config_store) == 5.0

    config_store.mutate(
        lambda d: d.setdefault("dns", {}).update({"cache_prefetch_before_expiry_seconds": 2})
    )
    assert dns_server.cache_maintenance_interval(config_store) == 1.0


def test_prefetch_submission_is_bounded_and_cancelled_jobs_are_unmarked(monkeypatch):
    class _Cache:
        def __init__(self):
            self.marked = set()
            self.cleared = set()

        def mark_prefetching(self, key):
            self.marked.add(key)

        def clear_prefetching(self, key):
            self.cleared.add(key)

    class _Future:
        def __init__(self):
            self.callbacks = []
            self._cancelled = False

        def add_done_callback(self, callback):
            self.callbacks.append(callback)

        def cancelled(self):
            return self._cancelled

        def finish(self, cancelled=False):
            self._cancelled = cancelled
            for callback in self.callbacks:
                callback(self)

    class _Pool:
        def __init__(self):
            self.futures = []

        def submit(self, _fn, _key):
            future = _Future()
            self.futures.append(future)
            return future

    cache = _Cache()
    pool = _Pool()
    resolver = type(
        "_Resolver",
        (),
        {"_cache": cache, "_prefetch_one": lambda self, key: None},
    )()
    monkeypatch.setattr(dns_server, "_PREFETCH_POOL", pool)
    monkeypatch.setattr(dns_server, "_PREFETCH_SLOTS", threading.BoundedSemaphore(2))

    first = ("a.example.", 1, 1, "")
    second = ("b.example.", 1, 1, "")
    third = ("c.example.", 1, 1, "")
    assert dns_server._submit_prefetch(resolver, first)
    assert dns_server._submit_prefetch(resolver, second)
    assert not dns_server._submit_prefetch(resolver, third)
    assert cache.marked == {first, second}

    # A queued job cancelled at shutdown must release both its capacity slot
    # and its cache marker so a later maintenance tick can retry it.
    pool.futures[0].finish(cancelled=True)
    assert first in cache.cleared
    assert dns_server._submit_prefetch(resolver, third)


def test_prefetch_submit_failure_clears_marker_and_releases_slot(monkeypatch):
    class _Cache:
        def __init__(self):
            self.marked = set()
            self.cleared = set()

        def mark_prefetching(self, key):
            self.marked.add(key)

        def clear_prefetching(self, key):
            self.cleared.add(key)

    class _Pool:
        def submit(self, _fn, _key):
            raise RuntimeError("executor is shutting down")

    cache = _Cache()
    resolver = type("_Resolver", (), {"_cache": cache, "_prefetch_one": lambda self, key: None})()
    monkeypatch.setattr(dns_server, "_PREFETCH_POOL", _Pool())
    monkeypatch.setattr(dns_server, "_PREFETCH_SLOTS", threading.BoundedSemaphore(1))
    key = ("retry.example.", 1, 1, "")

    assert not dns_server._submit_prefetch(resolver, key)
    assert key in cache.cleared
    # The slot was released despite the failed submission.
    assert dns_server._PREFETCH_SLOTS.acquire(blocking=False)
    dns_server._PREFETCH_SLOTS.release()



def test_cache_maintenance_prunes_dnssec_status_without_dns_answer_cache(config_store, tmp_path):
    class _DnssecCache:
        def __init__(self):
            self.cleared = 0

        def clear_expired(self):
            self.cleared += 1

    dnssec_cache = _DnssecCache()
    resolver = FilteringResolver(
        BlocklistManager(config_store, tmp_path / "cache"),
        _NullStats(),
        config_store,
        dnssec_cache=dnssec_cache,
    )

    resolver.maintain_cache()

    assert dnssec_cache.cleared == 1
