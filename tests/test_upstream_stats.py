# SPDX-License-Identifier: BSD-3-Clause AND LicenseRef-Commons-Clause
# See the LICENSE file in the project root for full license terms.

import threading

from app import upstream_stats as upstream_stats_module
from app.upstream_stats import UpstreamStats


def test_all_configured_upstreams_includes_domain_and_group_only_entries(config_store):
    config_store.mutate(
        lambda d: d.update(
            {
                "dns": {"upstreams": ["1.1.1.1:53"]},
                "domain_upstreams": [{"domains": ["work.example"], "upstreams": ["10.0.0.1:53"]}],
                "client_groups": [{"name": "kids", "match": [], "upstreams": ["9.9.9.9:53", "#10.0.0.2:53"]}],
            }
        )
    )
    stats = UpstreamStats(config_store)

    upstreams = set(stats._all_configured_upstreams())

    assert upstreams == {"1.1.1.1:53", "10.0.0.1:53", "9.9.9.9:53"}

    stats.stop()



def test_upstream_samples_are_bounded_per_server(config_store, monkeypatch):
    monkeypatch.setattr(upstream_stats_module, "_MAX_SAMPLES_PER_UPSTREAM", 3)
    stats = UpstreamStats(config_store)
    try:
        for latency in range(5):
            stats.record("1.1.1.1:53", float(latency), True)

        samples = stats._samples["1.1.1.1:53"]
        assert samples.maxlen == 3
        assert [sample[1] for sample in samples] == [2.0, 3.0, 4.0]
    finally:
        stats.stop()


class _ManualFuture:
    def __init__(self):
        self._callbacks = []

    def add_done_callback(self, callback):
        self._callbacks.append(callback)

    def complete(self):
        for callback in self._callbacks:
            callback(self)


class _ManualProbePool:
    def __init__(self):
        self.submitted = []
        self.futures = []

    def submit(self, _fn, upstream):
        future = _ManualFuture()
        self.submitted.append(upstream)
        self.futures.append(future)
        return future

    def complete_all(self):
        for future in self.futures:
            future.complete()
        self.futures.clear()

    def shutdown(self, wait=False, cancel_futures=True):
        self.complete_all()


def test_probe_batches_are_bounded_and_rotate_fairly_when_busy(config_store, monkeypatch):
    upstreams = [f"192.0.2.{i}:53" for i in range(1, 6)]
    config_store.mutate(lambda d: d.setdefault("dns", {}).update({"upstreams": upstreams}))
    monkeypatch.setattr(upstream_stats_module, "_MAX_PROBES_PER_CYCLE", 2)

    stats = UpstreamStats(config_store)
    pool = _ManualProbePool()
    stats._probe_pool.shutdown(wait=False, cancel_futures=True)
    stats._probe_pool = pool
    stats._probe_slots = threading.BoundedSemaphore(2)

    try:
        first = stats._probe_once()
        assert first == ["192.0.2.1:53", "192.0.2.2:53"]
        assert len(pool.submitted) == 2

        # No capacity is available. The next batch is deferred, not queued,
        # and the cursor remains at the first unscheduled server.
        assert stats._probe_once() == []
        assert stats._probe_cursor == 2
        assert len(pool.submitted) == 2

        pool.complete_all()
        second = stats._probe_once()
        assert second == ["192.0.2.3:53", "192.0.2.4:53"]
        pool.complete_all()

        third = stats._probe_once()
        assert third == ["192.0.2.5:53", "192.0.2.1:53"]
        assert len(pool.submitted) == 6
        pool.complete_all()
    finally:
        stats.stop()
