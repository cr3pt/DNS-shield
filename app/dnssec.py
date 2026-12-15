# SPDX-License-Identifier: BSD-3-Clause AND LicenseRef-Commons-Clause
# See the LICENSE file in the project root for full license terms.

from __future__ import annotations

import threading
import time
from collections import OrderedDict

_MAX_ENTRIES = 20_000


class DnssecCache:
    """Bounded, short-lived DNSSEC status hints for the dashboard."""

    def __init__(self, ttl_seconds: float = 3600.0):
        self._ttl_seconds = max(1.0, ttl_seconds)
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, tuple[bool, float]] = OrderedDict()

    def set_ttl(self, ttl_seconds: float) -> None:
        with self._lock:
            self._ttl_seconds = max(1.0, ttl_seconds)

    def record(self, qname: str, secure: bool) -> None:
        with self._lock:
            self._entries[qname] = (secure, time.time() + self._ttl_seconds)
            self._entries.move_to_end(qname)
            while len(self._entries) > _MAX_ENTRIES:
                self._entries.popitem(last=False)

    def status(self, qname: str) -> bool | None:
        now = time.time()
        with self._lock:
            entry = self._entries.get(qname)
            if entry is None:
                return None
            secure, expires_at = entry
            if expires_at < now:
                del self._entries[qname]
                return None
            self._entries.move_to_end(qname)
            return secure

    def clear_expired(self) -> None:
        now = time.time()
        with self._lock:
            expired = [key for key, (_secure, expires_at) in self._entries.items() if expires_at < now]
            for key in expired:
                del self._entries[key]

    def counts(self) -> dict[str, int]:
        now = time.time()
        secure = 0
        insecure = 0
        with self._lock:
            expired = []
            for key, (is_secure, expires_at) in self._entries.items():
                if expires_at < now:
                    expired.append(key)
                elif is_secure:
                    secure += 1
                else:
                    insecure += 1
            for key in expired:
                del self._entries[key]
        return {"secure": secure, "insecure": insecure}
