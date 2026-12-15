# SPDX-License-Identifier: BSD-3-Clause AND LicenseRef-Commons-Clause
# See the LICENSE file in the project root for full license terms.

"""Measure DNS UDP throughput and client-observed latency against a resolver.

Run this from another machine on the LAN where possible, not on the DNS host:
the load generator itself consumes CPU and would distort host measurements.
"""

from __future__ import annotations

import argparse
import json
import random
import socket
import struct
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import dnslib

_MAX_LATENCY_SAMPLES = 250_000


def percentile(values: list[float], percent: float) -> float | None:
    """Return a linearly interpolated percentile, or None for no samples."""
    if not values:
        return None
    if not 0 <= percent <= 100:
        raise ValueError("percent must be between 0 and 100")
    ordered = sorted(values)
    position = (len(ordered) - 1) * percent / 100
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def _worker(
    host: str,
    port: int,
    qname: str,
    qtype: str,
    unique_subdomains: bool,
    deadline: float,
    timeout: float,
    max_samples: int,
) -> dict[str, Any]:
    sent = 0
    responses = 0
    timeouts = 0
    errors = 0
    latency_samples: list[float] = []
    rcode_counts: Counter[str] = Counter()
    rng = random.Random()

    try:
        family, socktype, proto, _canonname, address = socket.getaddrinfo(
            host, port, type=socket.SOCK_DGRAM
        )[0]
        base_payload = dnslib.DNSRecord.question(qname, qtype=qtype).pack()
        with socket.socket(family, socktype, proto) as sock:
            sock.connect(address)
            sequence = 0
            samples_seen = 0
            while time.monotonic() < deadline:
                query_name = f"{sequence}.{qname}" if unique_subdomains else qname
                payload = (
                    dnslib.DNSRecord.question(query_name, qtype=qtype).pack()
                    if unique_subdomains
                    else base_payload
                )
                query_id = sequence & 0xFFFF
                wire = struct.pack("!H", query_id) + payload[2:]
                sequence += 1
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock.settimeout(min(timeout, max(0.01, remaining)))
                started = time.perf_counter()
                sent += 1
                try:
                    sock.send(wire)
                    data = sock.recv(65535)
                    reply = dnslib.DNSRecord.parse(data)
                except TimeoutError:
                    timeouts += 1
                    continue
                except OSError:
                    errors += 1
                    break
                except (dnslib.DNSError, ValueError):
                    errors += 1
                    continue

                if reply.header.id != query_id:
                    errors += 1
                    continue

                elapsed_ms = (time.perf_counter() - started) * 1000
                responses += 1
                rcode_counts[dnslib.RCODE.get(reply.header.rcode, str(reply.header.rcode))] += 1
                samples_seen += 1
                if len(latency_samples) < max_samples:
                    latency_samples.append(elapsed_ms)
                else:
                    # Reservoir sampling keeps memory bounded during long runs.
                    index = rng.randrange(samples_seen)
                    if index < max_samples:
                        latency_samples[index] = elapsed_ms
    except (OSError, dnslib.DNSError, ValueError):
        errors += 1

    return {
        "sent": sent,
        "responses": responses,
        "timeouts": timeouts,
        "errors": errors,
        "latencies": latency_samples,
        "rcodes": rcode_counts,
    }


def run_benchmark(
    host: str,
    port: int = 53,
    qname: str = "example.com",
    qtype: str = "A",
    duration: float = 60,
    concurrency: int = 1,
    timeout: float = 2,
    unique_subdomains: bool = False,
) -> dict[str, Any]:
    if duration <= 0:
        raise ValueError("duration must be greater than zero")
    if not 1 <= concurrency <= 128:
        raise ValueError("concurrency must be between 1 and 128")
    if timeout <= 0:
        raise ValueError("timeout must be greater than zero")

    started = time.monotonic()
    deadline = started + duration
    per_worker_samples = max(1, _MAX_LATENCY_SAMPLES // concurrency)
    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [
            executor.submit(
                _worker,
                host,
                port,
                qname,
                qtype,
                unique_subdomains,
                deadline,
                timeout,
                per_worker_samples,
            )
            for _ in range(concurrency)
        ]
        parts = [future.result() for future in futures]
    elapsed = max(time.monotonic() - started, 0.001)

    sent = sum(part["sent"] for part in parts)
    responses = sum(part["responses"] for part in parts)
    timeouts = sum(part["timeouts"] for part in parts)
    errors = sum(part["errors"] for part in parts)
    latencies = [value for part in parts for value in part["latencies"]]
    rcodes: Counter[str] = Counter()
    for part in parts:
        rcodes.update(part["rcodes"])

    return {
        "target": f"{host}:{port}",
        "qname": qname,
        "qtype": qtype,
        "query_mode": "unique-subdomains" if unique_subdomains else "repeated-name",
        "duration_seconds": round(elapsed, 3),
        "concurrency": concurrency,
        "queries_sent": sent,
        "responses": responses,
        "timeouts": timeouts,
        "errors": errors,
        "responses_per_second": round(responses / elapsed, 2),
        "response_ratio": round(responses / sent, 4) if sent else 0.0,
        "rcode_counts": dict(sorted(rcodes.items())),
        "latency_ms": {
            "samples": len(latencies),
            "min": round(min(latencies), 3) if latencies else None,
            "p50": round(percentile(latencies, 50), 3) if latencies else None,
            "p95": round(percentile(latencies, 95), 3) if latencies else None,
            "p99": round(percentile(latencies, 99), 3) if latencies else None,
            "max": round(max(latencies), 3) if latencies else None,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="DNS-shield address or hostname")
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--qname", default="example.com")
    parser.add_argument("--qtype", default="A")
    parser.add_argument("--duration", type=float, default=60)
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--timeout", type=float, default=2)
    parser.add_argument(
        "--unique-subdomains",
        action="store_true",
        help="query <counter>.<qname>; use only with a domain/zone you control",
    )
    parser.add_argument("--output", type=Path, help="write the JSON report to this file")
    args = parser.parse_args(argv)

    try:
        report = run_benchmark(
            host=args.host,
            port=args.port,
            qname=args.qname,
            qtype=args.qtype,
            duration=args.duration,
            concurrency=args.concurrency,
            timeout=args.timeout,
            unique_subdomains=args.unique_subdomains,
        )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
