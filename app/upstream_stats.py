# SPDX-License-Identifier: BSD-3-Clause AND LicenseRef-Commons-Clause
# See the LICENSE file in the project root for full license terms.

from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor

from dnslib import DNSRecord

from app import upstream as upstream_transport

logger = logging.getLogger("dnsshield.upstream_stats")

Sample = tuple[float, float, bool]
_MAX_SAMPLES_PER_UPSTREAM = 1024
_PROBE_WORKERS = 2
_MAX_PENDING_PROBES = 16
_MAX_PROBES_PER_CYCLE = 16


class UpstreamStats:
    def __init__(self, config_store, probe_domain: str = "example.com", probe_timeout: float = 3.0):
        self._config = config_store
        self._probe_domain = probe_domain
        self._probe_timeout = probe_timeout
        self._lock = threading.Lock()
        self._samples: dict[str, deque[Sample]] = defaultdict(
            lambda: deque(maxlen=_MAX_SAMPLES_PER_UPSTREAM)
        )
        self._stop_event = threading.Event()
        self._probe_pool = ThreadPoolExecutor(max_workers=_PROBE_WORKERS, thread_name_prefix="upstream-probe")
        self._probe_slots = threading.BoundedSemaphore(_MAX_PENDING_PROBES)
        self._probe_cursor = 0

        threading.Thread(target=self._probe_loop, name="upstream-prober", daemon=True).start()

    def _window_seconds(self) -> float:
        minutes = float(self._config.get("dns", "upstream_stats_window_minutes", default=15))
        return max(1.0, minutes) * 60

    def record(self, upstream: str, latency: float, success: bool) -> None:
        now = time.time()
        cutoff = now - self._window_seconds()
        with self._lock:
            dq = self._samples[upstream]
            dq.append((now, latency, success))
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            if not dq:
                self._samples.pop(upstream, None)

    def _entries(self, upstream: str) -> list[Sample]:
        cutoff = time.time() - self._window_seconds()
        with self._lock:
            dq = self._samples.get(upstream)
            if not dq:
                return []
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            if not dq:
                self._samples.pop(upstream, None)
                return []
            return list(dq)

    def average_latency(self, upstream: str) -> float | None:
        total = 0.0
        count = 0
        for _, latency, ok in self._entries(upstream):
            if ok:
                total += latency
                count += 1
        return total / count if count else None

    def stability_penalty(self, upstream: str) -> float | None:
        entries = self._entries(upstream)
        if not entries:
            return None
        oks = [lat for _, lat, ok in entries if ok]
        failure_rate = 1 - (len(oks) / len(entries))
        if not oks:
            return None
        mean = sum(oks) / len(oks)
        variance = sum((x - mean) ** 2 for x in oks) / len(oks)
        coeff_of_variation = (variance**0.5) / mean if mean > 0 else 0.0
        return failure_rate * 10 + coeff_of_variation

    def rank(self, upstreams: list[str], strategy: str) -> list[str]:
        if strategy not in ("fastest", "most_stable"):
            return list(upstreams)

        scored: list[tuple[float, str]] = []
        unscored: list[str] = []
        for u in upstreams:
            value = self.average_latency(u) if strategy == "fastest" else self.stability_penalty(u)
            if value is None:
                unscored.append(u)
            else:
                scored.append((value, u))
        scored.sort(key=lambda pair: pair[0])
        return [u for _, u in scored] + unscored

    def snapshot(self) -> dict[str, dict]:
        result = {}
        with self._lock:
            upstreams = list(self._samples)
        for upstream in upstreams:
            entries = self._entries(upstream)
            if not entries:
                continue
            oks = [lat for _, lat, ok in entries if ok]
            result[upstream] = {
                "samples": len(entries),
                "success_rate": len(oks) / len(entries),
                "avg_latency_ms": round(sum(oks) / len(oks) * 1000, 1) if oks else None,
            }
        return result

    def _all_configured_upstreams(self) -> list[str]:
        upstreams: set[str] = set(self._config.get("dns", "upstreams", default=[]) or [])
        for rule in self._config.get("domain_upstreams", default=[]) or []:
            upstreams.update(rule.get("upstreams") or [])
        for group in self._config.get("client_groups", default=[]) or []:
            upstreams.update(group.get("upstreams") or [])
        return sorted(u for u in upstreams if not upstream_transport.is_disabled(u))

    def _submit_probe(self, upstream: str) -> bool:
        if not self._probe_slots.acquire(blocking=False):
            return False
        try:
            future = self._probe_pool.submit(self._probe_one, upstream)
        except RuntimeError:
            self._probe_slots.release()
            return False
        future.add_done_callback(lambda _completed: self._probe_slots.release())
        return True

    def _probe_once(self) -> list[str]:
        """Schedule one bounded, rotating batch of configured upstream probes."""
        upstreams = self._all_configured_upstreams()
        if not upstreams:
            self._probe_cursor = 0
            return []

        count = min(len(upstreams), _MAX_PROBES_PER_CYCLE)
        start = self._probe_cursor % len(upstreams)
        batch = [upstreams[(start + offset) % len(upstreams)] for offset in range(count)]

        submitted = []
        for upstream in batch:
            if not self._submit_probe(upstream):
                break
            submitted.append(upstream)
        # Keep the cursor at the first unscheduled upstream when the probe
        # queue is full, so a busy cycle does not skip entries indefinitely.
        self._probe_cursor = (start + len(submitted)) % len(upstreams)
        return submitted

    def _probe_loop(self) -> None:
        while not self._stop_event.wait(120):
            self._probe_once()

    def _probe_one(self, upstream: str) -> None:
        request = DNSRecord.question(self._probe_domain, qtype="A").pack()
        start = time.monotonic()
        try:
            upstream_transport.forward(request, upstream, self._probe_timeout)
            self.record(upstream, time.monotonic() - start, True)
        except Exception as exc:
            self.record(upstream, time.monotonic() - start, False)
            logger.debug("health probe for upstream %s failed: %s", upstream, exc)

    def stop(self) -> None:
        self._stop_event.set()
        self._probe_pool.shutdown(wait=False, cancel_futures=True)
