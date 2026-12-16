# SPDX-License-Identifier: BSD-3-Clause AND LicenseRef-Commons-Clause
# See the LICENSE file in the project root for full license terms.

from __future__ import annotations

import ipaddress
import json
import logging
import re
import threading
import time
import unicodedata
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import regex
import requests

from app.netmatch import best_matching_group, client_matches
from app.schedule import group_access_override, is_schedule_blocked
from app.services import blocked_service, service_name
from app.typosquat import DEFAULT_PROTECTED_DOMAINS, find_typosquat_match
from app.upstream import matches_domain_or_parent, protected_hostnames
from app.url_safety import check_public_url, public_dns_guard, upstream_resolver

logger = logging.getLogger("dnsshield.blocklist")

_HOSTS_PREFIXES = ("0.0.0.0 ", "127.0.0.1 ", "::1 ", "0.0.0.0\t", "127.0.0.1\t")
_ADBLOCK_RE = re.compile(r"^\|\|([a-z0-9.\-_]+)\^")
_ADBLOCK_EXCEPTION_RE = re.compile(r"^@@\|\|([a-z0-9.\-_]+)\^")
# Labels may contain "_" (e.g. _dmarc, some tracker hostnames) - real lists use it.
_DOMAIN_RE = re.compile(
    r"^[a-z0-9_]([a-z0-9\-_]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9\-_]{0,61}[a-z0-9_])?)+$"
)

DEFAULT_LOCAL_TLDS = ("local", "lan", "home", "internal", "corp", "home.arpa")

_FETCH_CACHE_TTL_SECONDS = 60.0
_MAX_REDIRECTS = 5
_SIGNATURE_CHECK_SECONDS = 10.0
_REDIRECT_CODES = (301, 302, 303, 307, 308)
_DEFAULT_MAX_DOWNLOAD_MB = 512
_REGEX_MATCH_TIMEOUT_SECONDS = 0.2
# A query asks for its client's group several times (blocking, SafeSearch,
# upstreams); the answer is reused for this long, or until the config changes.
_GROUP_CACHE_SECONDS = 5.0
_GROUP_CACHE_MAX = 4096
_REDOS_PROBE_TIMEOUT_SECONDS = 0.5
_REDOS_PROBE_STRINGS = tuple(f"{'a' * n}!" for n in (8, 16, 32, 48, 63)) + tuple("a" * n for n in (32, 63))


def check_regex_pattern_safety(pattern: str) -> None:
    compiled = regex.compile(pattern)
    for probe in _REDOS_PROBE_STRINGS:
        try:
            compiled.search(probe, timeout=_REDOS_PROBE_TIMEOUT_SECONDS)
        except TimeoutError:
            raise ValueError(
                f"pattern is too slow against a {len(probe)}-character test string "
                "(likely catastrophic backtracking) and was rejected - DNS labels can be up to 63 "
                "characters, and a slow pattern here can stall the entire resolver"
            ) from None


def is_non_latin_domain(domain: str) -> bool:
    if "xn--" in domain:
        decoded_labels = []
        for label in domain.split("."):
            if label.startswith("xn--"):
                try:
                    label = label.encode("ascii").decode("idna")
                except (UnicodeError, UnicodeDecodeError):
                    pass
            decoded_labels.append(label)
        domain = ".".join(decoded_labels)

    for ch in domain:
        if ch in ".-_" or ch.isdigit() or ch.isascii():
            continue
        name = unicodedata.name(ch, "")
        if not name or (not name.startswith("LATIN") and "COMBINING" not in name):
            return True
    return False


_FORMAT_LABELS = {
    "hosts": "hosts file (0.0.0.0/127.0.0.1 domain)",
    "adblock": "AdBlock/uBlock syntax (||domain^)",
    "adblock_exception": "AdBlock exception (@@||domain^)",
    "plain": "plain domain list",
}


def _parse_line_all(line: str) -> list[tuple[str, str]]:
    """Every (domain, format) entry on one list line - a hosts-file line can
    name several domains ("0.0.0.0 a.example b.example")."""
    line = line.strip().lower()
    if not line or line.startswith(("#", "!", ";")):
        return []

    if line.startswith("@@||"):
        m = _ADBLOCK_EXCEPTION_RE.match(line)
        if not m:
            return []
        candidates, fmt = [m.group(1)], "adblock_exception"
    elif line.startswith("||"):
        m = _ADBLOCK_RE.match(line)
        if not m:
            return []
        candidates, fmt = [m.group(1)], "adblock"
    elif line.startswith(_HOSTS_PREFIXES):
        parts = line.split("#", 1)[0].split()
        if len(parts) < 2:
            return []
        candidates, fmt = parts[1:], "hosts"
    elif line.startswith("@@"):
        return []
    else:
        parts = line.split()
        candidates, fmt = (parts[:1] if parts else []), "plain"

    result = []
    for domain in candidates:
        domain = domain.strip().rstrip(".")
        if domain in ("localhost", "local", "broadcasthost", "localhost.localdomain", "ip6-localhost"):
            continue
        if _DOMAIN_RE.match(domain):
            result.append((domain, fmt))
    return result


def _parse_line(line: str) -> tuple[str, str] | None:
    entries = _parse_line_all(line)
    return entries[0] if entries else None


def parse_list(text: str) -> tuple[set[str], dict[str, int], set[str]]:
    domains: set[str] = set()
    exceptions: set[str] = set()
    format_counts: dict[str, int] = {}
    for raw_line in text.splitlines():
        for domain, fmt in _parse_line_all(raw_line):
            format_counts[fmt] = format_counts.get(fmt, 0) + 1
            if fmt == "adblock_exception":
                exceptions.add(domain)
            else:
                domains.add(domain)
    return domains, format_counts, exceptions


_MIXED_FORMAT_THRESHOLD = 0.02


def describe_format(format_counts: dict[str, int]) -> str:
    if not format_counts:
        return "unknown"
    total = sum(format_counts.values())
    present = [fmt for fmt, count in format_counts.items() if count / total >= _MIXED_FORMAT_THRESHOLD]
    if len(present) == 1:
        return _FORMAT_LABELS.get(present[0], present[0])
    labels = " + ".join(_FORMAT_LABELS.get(fmt, fmt) for fmt in sorted(present, key=lambda f: -format_counts[f]))
    return f"mixed formats ({labels})"


_IP_FORMAT_LABELS = {"ip": "IP list", "cidr": "CIDR list"}


def parse_ip_list(text: str) -> tuple[set[str], dict[str, int], set[str]]:
    entries: set[str] = set()
    format_counts: dict[str, int] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "!", ";")):
            continue
        candidate = line.split()[0] if line.split() else ""
        candidate = candidate.rstrip(",")
        if not candidate:
            continue
        if "/" in candidate:
            try:
                ipaddress.ip_network(candidate, strict=False)
            except ValueError:
                continue
            fmt = "cidr"
        else:
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                continue
            fmt = "ip"
        entries.add(candidate)
        format_counts[fmt] = format_counts.get(fmt, 0) + 1
    return entries, format_counts, set()


def describe_ip_format(format_counts: dict[str, int]) -> str:
    if not format_counts:
        return "unknown"
    present = list(format_counts.keys())
    if len(present) == 1:
        return _IP_FORMAT_LABELS.get(present[0], present[0])
    labels = " + ".join(_IP_FORMAT_LABELS.get(fmt, fmt) for fmt in sorted(present, key=lambda f: -format_counts[f]))
    return f"mixed ({labels})"


_TLD_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def normalize_tld(value: str) -> str:
    """Normalize a user-typed top-level domain (".RU", "ru.", "рф") to the
    lowercase ASCII form DNS queries arrive in ("ru", "xn--p1ai").

    Multi-label suffixes such as "co.uk" are accepted too, since matching is
    plain suffix matching anyway. Raises ValueError for anything that isn't a
    valid domain suffix."""
    text = (value or "").strip().strip(".").lower()
    if not text:
        raise ValueError("Empty TLD")
    try:
        text = text.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Invalid TLD: {value!r}") from exc
    labels = text.split(".")
    if len(text) > 253 or not all(_TLD_LABEL_RE.match(label) for label in labels):
        raise ValueError(f"Invalid TLD: {value!r}")
    return text


class _SourceIndex:
    """Which list a domain (or IP) came from - only asked when something is
    blocked, to label it. Answered from the per-list sets that are in memory
    anyway, instead of a domain -> list-name dict as large as all the lists
    together (millions of entries for big lists)."""

    __slots__ = ("_sources", "_extra")

    def __init__(self, sources: Iterable[tuple[str, set[str], set[str]]] = ()):
        self._sources = list(sources)  # (name, domains, exceptions), in priority order
        self._extra: dict[str, str] = {}

    def get(self, key: str, default: str | None = None) -> str | None:
        for name, domains, exceptions in self._sources:
            if key in domains and key not in exceptions:
                return name
        return self._extra.get(key, default)

    def setdefault(self, key: str, value: str) -> str:
        found = self.get(key)
        if found is None:
            self._extra[key] = value
            return value
        return found


def _normalized_domain_set(domains: Iterable[str]) -> frozenset[str]:
    return frozenset(d for d in (str(x).strip().strip(".").lower() for x in domains) if d)


class BlocklistManager:
    def __init__(self, config_store, cache_dir: Path, mac_resolver=None, client_names=None):
        self._config = config_store
        self._cache_dir = cache_dir
        self._group_cache: dict[str, tuple[int | None, float, dict[str, Any] | None]] = {}
        self._mac_resolver = mac_resolver
        self._mac_pattern_lock = threading.Lock()
        self._mac_patterns_version: int | None = None
        self._mac_patterns_enabled = False
        self._client_names = client_names
        self._cache_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._blocked: frozenset[str] = frozenset()
        self._allowed: frozenset[str] = frozenset()
        self._domain_source: _SourceIndex = _SourceIndex()
        self._source_counts: dict[str, int] = {}
        self._source_formats: dict[str, str] = {}
        self._allow_source_counts: dict[str, int] = {}
        self._allow_source_formats: dict[str, str] = {}
        self._group_blocked: dict[str, frozenset[str]] = {}
        self._carve_outs: dict[str, frozenset[str]] = {}
        self._group_carve_outs: dict[str, dict[str, frozenset[str]]] = {}
        self._group_domain_source: dict[str, _SourceIndex] = {}
        self._group_source_counts: dict[str, dict[str, int]] = {}
        self._group_source_formats: dict[str, dict[str, str]] = {}
        self._alert_matched: frozenset[str] = frozenset()
        self._alert_domain_source: dict[str, str] = {}
        self._alert_source_counts: dict[str, int] = {}
        self._alert_source_formats: dict[str, str] = {}
        self._last_refresh: float | None = None
        self._loaded_signature: str | None = None
        self._refresh_lock = threading.Lock()
        self._refresh_request_lock = threading.Lock()
        self._refresh_requested = False
        self._refresh_worker: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._fetch_cache: dict[tuple[str, Any], tuple[float, set[str], dict[str, int], set[str]]] = {}
        self._fetch_cache_lock = threading.Lock()
        # Per-source download bookkeeping, keyed by source name (the same key
        # the cache file is derived from): when the list was last downloaded
        # successfully, when a download was last attempted, and the error of
        # the last attempt if it failed.
        self._source_status: dict[str, dict[str, Any]] = {}

        self._regex_lock = threading.Lock()
        self._regex_cache_key: tuple[str, ...] | None = None
        self._regex_cache_compiled: list[tuple[str, regex.Pattern]] = []

        self._answer_ip_exact: frozenset[str] = frozenset()
        self._answer_ip_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._answer_ip_source: _SourceIndex = _SourceIndex()
        self._answer_ip_source_counts: dict[str, int] = {}
        self._answer_ip_source_formats: dict[str, str] = {}

        self._typosquat_lock = threading.Lock()
        self._typosquat_cache: dict[str, tuple[str, str, int] | None] = {}

        # Manual allow/deny lists and blocked TLDs as frozensets, rebuilt once
        # per config version (a Pi-hole/AdGuard import can put thousands of
        # entries there, and they're checked on every query).
        self._rule_sets_version: int | None = None
        self._rule_sets: dict[tuple[str, ...], frozenset[str]] = {}
        self._rule_sets_lock = threading.Lock()

    def is_blocked(self, qname: str, client_ip: str | None = None) -> bool:
        return self.block_reason(qname, client_ip) is not None

    def is_paused(self) -> bool:
        if not self._config.get("pause", "active", default=False):
            return False
        until = self._config.get("pause", "until", default=None)
        return until is None or time.time() < until

    def block_reason(self, qname: str, client_ip: str | None = None) -> str | None:
        qname = qname.rstrip(".").lower()

        group = self._find_group(client_ip)

        group_key = ("group", str(group.get("id", "")), str(group.get("name", ""))) if group else ()

        def matches(key: tuple[str, ...], domains: Iterable[str] | None) -> bool:
            if not domains:
                return False
            return matches_domain_or_parent(qname, self._domain_set(key, domains))

        if matches_domain_or_parent(qname, protected_hostnames(self._config)):
            return None
        # Blocking a whole client and a group's bedtime schedule are access
        # controls, not filtering: pausing filtering ("let me reach this site
        # for 5 minutes") must not hand a blocked device or a child's group
        # their internet back.
        if self._is_client_blocked(client_ip):
            return "Client blocked (manually)"
        override = group_access_override(group)
        if override == "off":
            return f'Internet off (client group "{group.get("name", "")}")'
        if override is None and group is not None and is_schedule_blocked(group.get("schedule")):
            return f'Scheduled block (client group "{group.get("name", "")}")'
        if self.is_paused():
            return None
        if group and matches((*group_key, "denylist"), group.get("denylist")):
            return f"Denylist (client group \"{group.get('name', '')}\")"
        if group:
            service_id = blocked_service(qname, group.get("blocked_services"))
            if service_id is not None:
                return f'Blocked service: {service_name(service_id)} (client group "{group.get("name", "")}")'
        if matches(("denylist",), self._config.get("denylist", default=[])):
            return "Denylist (manually added)"
        service_id = blocked_service(qname, self._config.get("blocked_services", default=[]))
        if service_id is not None:
            return f"Blocked service: {service_name(service_id)}"
        if self._config.get("dns", "regex_denylist_enabled", default=False):
            for pattern_text, pattern in self._compiled_regex_patterns():
                try:
                    matched = pattern.search(qname, timeout=_REGEX_MATCH_TIMEOUT_SECONDS)
                except TimeoutError:
                    logger.warning("regex denylist pattern %r timed out matching %r - skipping", pattern_text, qname)
                    continue
                if matched:
                    return f"Denylist (regex, experimental): {pattern_text}"
        if group and matches((*group_key, "allowlist"), group.get("allowlist")):
            return None
        if matches(("allowlist",), self._config.get("allowlist", default=[])):
            return None

        with self._lock:
            allowed, blocked, domain_source = self._allowed, self._blocked, self._domain_source
            carve_outs, group_carve_outs = self._carve_outs, self._group_carve_outs
            group_blocked = self._group_blocked
            group_domain_source = self._group_domain_source

        if self._find_match(qname, allowed) is not None:
            return None
        if group is not None and not group.get("enabled", True):
            return None

        tld = self.blocked_tld_match(qname)
        if tld is not None:
            return f"Blocked TLD: .{tld}"

        if self._config.get("dns", "block_non_latin", default=False) and is_non_latin_domain(qname):
            return "Non-Latin-script domain filter"

        matched = self._find_block_match(qname, blocked, carve_outs)
        if matched is not None:
            source = domain_source.get(matched)
            return f"Blocklist: {source}" if source else "Blocklist"

        if group is not None:
            group_name = group.get("name", "")
            matched = self._find_block_match(
                qname, group_blocked.get(group_name, frozenset()), group_carve_outs.get(group_name, {})
            )
            if matched is not None:
                source = group_domain_source.get(group_name, {}).get(matched)
                label = f'Blocklist (client group "{group_name}")'
                return f"{label}: {source}" if source else label

        return None

    def alert_match(self, qname: str) -> tuple[str, str | None] | None:
        qname = qname.rstrip(".").lower()
        with self._lock:
            alert_matched, alert_domain_source = self._alert_matched, self._alert_domain_source
        matched = self._find_match(qname, alert_matched)
        if matched is None:
            return None
        return matched, alert_domain_source.get(matched)

    def typosquat_match(self, qname: str) -> tuple[str, str, int] | None:
        if not self._config.get("dns", "typosquat_enabled", default=False):
            return None
        qname = qname.rstrip(".").lower()
        with self._typosquat_lock:
            if qname in self._typosquat_cache:
                return self._typosquat_cache[qname]

        extra = self._config.get("dns", "typosquat_extra_domains", default=[]) or []
        protected = list(DEFAULT_PROTECTED_DOMAINS) + list(extra)
        max_distance = int(self._config.get("dns", "typosquat_max_distance", default=2))
        result = find_typosquat_match(qname, protected, max_distance)

        with self._typosquat_lock:
            if len(self._typosquat_cache) > 50000:
                self._typosquat_cache.clear()
            self._typosquat_cache[qname] = result
        return result

    def clear_typosquat_cache(self) -> None:
        with self._typosquat_lock:
            self._typosquat_cache.clear()

    def local_tlds(self) -> list[str]:
        tlds = self._config.get("dns", "local_tld_list", default=None)
        return list(tlds) if tlds else list(DEFAULT_LOCAL_TLDS)

    def local_tld_match(self, qname: str) -> str | None:
        if not self._config.get("dns", "local_tld_alert_enabled", default=False):
            return None
        return self.local_tld_match_ignoring_toggle(qname)

    def local_tld_match_ignoring_toggle(self, qname: str) -> str | None:
        qname = qname.rstrip(".").lower()
        if not qname:
            return None
        for tld in self.local_tlds():
            tld = tld.strip(".").lower()
            if tld and (qname == tld or qname.endswith("." + tld)):
                return tld
        return None

    def blocked_tlds(self) -> list[str]:
        return [t for t in (self._config.get("blocked_tlds", default=[]) or []) if t]

    def blocked_tld_match(self, qname: str) -> str | None:
        """Return the entry of the blocked-TLD list that `qname` falls under
        (the longest one, if several do), or None."""
        qname = qname.rstrip(".").lower()
        if not qname:
            return None
        tlds = self.blocked_tlds()
        if not tlds:
            return None
        # Most specific suffix first, so the first hit is the longest entry.
        return self._find_match(qname, self._domain_set(("blocked_tlds",), tlds))

    def lookup_domain(self, qname: str) -> dict[str, Any]:
        qname = qname.rstrip(".").lower()
        reason = self.block_reason(qname)
        alert = self.alert_match(qname)
        typo = self.typosquat_match(qname)
        local_tld = self.local_tld_match_ignoring_toggle(qname)
        with self._lock:
            on_allowlist = self._find_match(qname, self._allowed) is not None
        return {
            "domain": qname,
            "blocked": reason is not None,
            "block_reason": reason,
            "on_allowlist": on_allowlist,
            "alert_rule": {"domain": alert[0], "source": alert[1]} if alert else None,
            "typosquat": {"protected": typo[0], "kind": typo[1], "distance": typo[2]} if typo else None,
            "local_tld": local_tld,
        }

    def _compiled_regex_patterns(self) -> list[tuple[str, regex.Pattern]]:
        patterns = tuple(self._config.get("denylist_regex", default=[]) or [])
        with self._regex_lock:
            if patterns != self._regex_cache_key:
                compiled = []
                for pat in patterns:
                    try:
                        compiled.append((pat, regex.compile(pat)))
                    except regex.error as exc:
                        logger.warning("skipping invalid regex denylist pattern %r: %s", pat, exc)
                self._regex_cache_compiled = compiled
                self._regex_cache_key = patterns
            return self._regex_cache_compiled

    def _domain_set(self, key: tuple[str, ...], domains: Iterable[str]) -> frozenset[str]:
        """`domains` normalized into a frozenset for O(labels) suffix lookups,
        cached under `key` until the config changes."""
        version = getattr(self._config, "version", None)
        if version is None:
            return _normalized_domain_set(domains)
        with self._rule_sets_lock:
            if self._rule_sets_version != version:
                self._rule_sets = {}
                self._rule_sets_version = version
            cached = self._rule_sets.get(key)
        if cached is not None:
            return cached
        result = _normalized_domain_set(domains)
        with self._rule_sets_lock:
            if self._rule_sets_version == version:
                self._rule_sets[key] = result
        return result

    @staticmethod
    def _find_match(qname: str, domain_set: frozenset[str]) -> str | None:
        if not domain_set:
            return None
        candidate = qname
        while True:
            if candidate in domain_set:
                return candidate
            dot = candidate.find(".")
            if dot < 0:
                return None
            candidate = candidate[dot + 1:]

    @staticmethod
    def _find_block_match(qname: str, domain_set: frozenset[str], carve_outs: dict[str, frozenset[str]]) -> str | None:
        """Like _find_match, but skips a blocked entry whose own list excepts
        the subdomain being asked for (||example.com^ + @@||sub.example.com^),
        and keeps looking at less specific entries from other lists."""
        if not domain_set:
            return None
        candidate = qname
        while True:
            if candidate in domain_set:
                excepted = carve_outs.get(candidate)
                if not excepted or not any(qname == e or qname.endswith("." + e) for e in excepted):
                    return candidate
            dot = candidate.find(".")
            if dot < 0:
                return None
            candidate = candidate[dot + 1:]

    def _needs_mac_lookup(self) -> bool:
        version = getattr(self._config, "version", None)
        if version is not None and version == self._mac_patterns_version:
            return self._mac_patterns_enabled
        with self._mac_pattern_lock:
            version = getattr(self._config, "version", None)
            if version is not None and version == self._mac_patterns_version:
                return self._mac_patterns_enabled
            groups = self._config.get("client_groups", default=[]) or []
            blocked = self._config.get("blocked_clients", default=[]) or []
            enabled = any(
                str(pattern).lower().startswith("mac:")
                for group in groups
                for pattern in (group.get("match") or [])
            ) or any(str(pattern).lower().startswith("mac:") for pattern in blocked)
            self._mac_patterns_version = version
            self._mac_patterns_enabled = enabled
            return enabled

    def mac_for(self, client_ip: str) -> str | None:
        if self._mac_resolver is None or not self._needs_mac_lookup():
            return None
        return self._mac_resolver.mac_for(client_ip)

    def _client_hostname(self, client_ip: str) -> str | None:
        return self._client_names.get(client_ip) if self._client_names is not None else None

    def group_name_for(self, client_ip: str | None) -> str | None:
        group = self._find_group(client_ip)
        return str(group.get("name", "")) if group is not None else None

    def group_for(self, client_ip: str | None) -> dict[str, Any] | None:
        return self._find_group(client_ip)

    def _find_group(self, client_ip: str | None) -> dict[str, Any] | None:
        if not client_ip:
            return None
        version = getattr(self._config, "version", None)
        now = time.monotonic()
        hit = self._group_cache.get(client_ip)
        if hit is not None and hit[0] == version and hit[1] > now:
            return hit[2]
        groups = self._config.get("client_groups", default=[]) or []
        group = None
        if groups:
            group = best_matching_group(
                groups,
                client_ip,
                mac=self.mac_for(client_ip),
                hostname=self._client_hostname(client_ip),
            )
        if version is not None:
            if len(self._group_cache) >= _GROUP_CACHE_MAX:
                self._group_cache.clear()
            self._group_cache[client_ip] = (version, now + _GROUP_CACHE_SECONDS, group)
        return group

    def safe_search_enabled_for(self, client_ip: str | None) -> bool:
        group = self._find_group(client_ip)
        if group is not None and group.get("safe_search") is not None:
            return bool(group.get("safe_search"))
        return bool(self._config.get("dns", "safe_search_enabled", default=False))

    def _is_client_blocked(self, client_ip: str | None) -> bool:
        if not client_ip:
            return False
        for pattern in self._config.get("blocked_clients", default=[]) or []:
            if client_matches(
                client_ip, pattern, mac=self.mac_for(client_ip), hostname=self._client_hostname(client_ip)
            ):
                return True
        return False

    def answer_ip_blocked(self, ip: str | None) -> str | None:
        if not ip:
            return None
        with self._lock:
            exact, nets, source = self._answer_ip_exact, self._answer_ip_nets, self._answer_ip_source
        if ip in exact:
            return source.get(ip, ip)
        if not nets:
            return None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for net in nets:
            if addr in net:
                return str(net)
        return None

    def answer_ip_source_counts(self) -> dict[str, int]:
        with self._lock:
            return dict(self._answer_ip_source_counts)

    def answer_ip_source_formats(self) -> dict[str, str]:
        with self._lock:
            return dict(self._answer_ip_source_formats)

    def answer_ip_total_count(self) -> int:
        with self._lock:
            return len(self._answer_ip_exact) + len(self._answer_ip_nets)

    def source_counts(self) -> dict[str, int]:
        with self._lock:
            return dict(self._source_counts)

    def source_formats(self) -> dict[str, str]:
        with self._lock:
            return dict(self._source_formats)

    def total_count(self) -> int:
        with self._lock:
            return len(self._blocked)

    def allow_source_counts(self) -> dict[str, int]:
        with self._lock:
            return dict(self._allow_source_counts)

    def allow_source_formats(self) -> dict[str, str]:
        with self._lock:
            return dict(self._allow_source_formats)

    def allowed_count(self) -> int:
        with self._lock:
            return len(self._allowed)

    def group_source_counts(self, group_name: str) -> dict[str, int]:
        with self._lock:
            return dict(self._group_source_counts.get(group_name, {}))

    def rename_group(self, old_name: str, new_name: str) -> None:
        with self._lock:
            for table in (
                self._group_blocked,
                self._group_domain_source,
                self._group_source_counts,
                self._group_source_formats,
            ):
                if old_name in table:
                    table[new_name] = table.pop(old_name)

    def group_source_formats(self, group_name: str) -> dict[str, str]:
        with self._lock:
            return dict(self._group_source_formats.get(group_name, {}))

    def group_total_count(self, group_name: str) -> int:
        with self._lock:
            return len(self._group_blocked.get(group_name, frozenset()))

    def alert_source_counts(self) -> dict[str, int]:
        with self._lock:
            return dict(self._alert_source_counts)

    def alert_source_formats(self) -> dict[str, str]:
        with self._lock:
            return dict(self._alert_source_formats)

    def alert_total_count(self) -> int:
        with self._lock:
            return len(self._alert_matched)

    def last_refresh(self) -> float | None:
        return self._last_refresh

    def source_update_info(self) -> dict[str, dict[str, Any]]:
        """Download status for every source seen so far, keyed by source name.

        Each entry has ``updated_at`` (unix time of the last successful
        download into the local cache, ``None`` if never downloaded),
        ``checked_at`` (last download attempt this process made, ``None`` if
        only the disk cache was read) and ``error`` (message from the last
        attempt if it failed, otherwise ``None``).
        """
        with self._fetch_cache_lock:
            return {name: dict(info) for name, info in self._source_status.items()}

    def _record_status(self, name: str, *, checked: float | None, error: str | None) -> None:
        cache_path = self._cache_path(name)
        try:
            updated = cache_path.stat().st_mtime if cache_path.exists() else None
        except OSError:
            updated = None
        with self._fetch_cache_lock:
            previous = self._source_status.get(name, {})
            self._source_status[name] = {
                "updated_at": updated,
                "checked_at": checked if checked is not None else previous.get("checked_at"),
                "error": error,
            }

    def _cache_path(self, name: str) -> Path:
        safe = re.sub(r"[^a-zA-Z0-9_.-]+", "_", name)
        return self._cache_dir / f"{safe}.cache"

    def _download(self, url: str) -> str:
        """GET a list over the network. Redirects are followed by hand so every
        hop gets the same public-address (SSRF) check as the first URL - a
        public list can't bounce the request to a box on the LAN - and the
        body is capped so a hostile or broken server can't exhaust memory."""
        max_mb = float(self._config.get("blocklists", "max_download_mb", default=_DEFAULT_MAX_DOWNLOAD_MB) or 0)
        max_bytes = int(max_mb * 1024 * 1024) if max_mb > 0 else None
        for _ in range(_MAX_REDIRECTS + 1):
            # The list host is resolved through the upstreams, not the
            # system resolver: on a box that uses DNS-shield as its own DNS,
            # the system answer for it may be our own block address.
            addresses = check_public_url(url, resolver=upstream_resolver(self._config))
            with public_dns_guard(url, addresses=addresses):
                resp = requests.get(url, timeout=15, allow_redirects=False, stream=True)
                try:
                    location = resp.headers.get("Location") if resp.status_code in _REDIRECT_CODES else None
                    if location:
                        url = urljoin(url, location)
                        continue
                    resp.raise_for_status()
                    chunks: list[bytes] = []
                    total = 0
                    for chunk in resp.iter_content(chunk_size=1 << 16):
                        total += len(chunk)
                        if max_bytes is not None and total > max_bytes:
                            raise ValueError(f"list is larger than the {max_mb:g} MB limit (blocklists.max_download_mb)")
                        chunks.append(chunk)
                finally:
                    resp.close()
            return b"".join(chunks).decode("utf-8", errors="replace")
        raise ValueError(f"too many redirects (more than {_MAX_REDIRECTS})")

    def _fetch_one(
        self, name: str, url: str, parser=parse_list, network: bool = True
    ) -> tuple[set[str], dict[str, int], set[str]]:
        cache_path = self._cache_path(name)

        if not network:
            self._record_status(name, checked=None, error=None)
            if cache_path.exists():
                return parser(cache_path.read_text(encoding="utf-8"))
            return (set(), {}, set())

        cache_key = (url, parser)
        now = time.time()
        with self._fetch_cache_lock:
            cached = self._fetch_cache.get(cache_key)
            if cached is not None and now - cached[0] < _FETCH_CACHE_TTL_SECONDS:
                return cached[1], cached[2], cached[3]

        try:
            text = self._download(url)
            cache_path.write_text(text, encoding="utf-8")
            self._record_status(name, checked=now, error=None)
        except Exception as exc:
            logger.warning("failed to fetch blocklist %r (%s): %s", name, url, exc)
            self._record_status(name, checked=now, error=str(exc) or exc.__class__.__name__)
            if cache_path.exists():
                text = cache_path.read_text(encoding="utf-8")
            else:
                result = (set(), {}, set())
                with self._fetch_cache_lock:
                    self._fetch_cache[cache_key] = (now, *result)
                return result
        result = parser(text)
        with self._fetch_cache_lock:
            self._fetch_cache[cache_key] = (now, *result)
        return result

    def _trim_fetch_cache(self) -> None:
        """The fetch cache only spares re-downloading a list that several
        places use (global and group sources) within one refresh. Drop what's
        past that, so a removed list's domains don't stay in memory forever."""
        now = time.time()
        with self._fetch_cache_lock:
            for key in [k for k, v in self._fetch_cache.items() if now - v[0] >= _FETCH_CACHE_TTL_SECONDS]:
                del self._fetch_cache[key]

    def _fetch_sources(
        self,
        sources: Iterable[dict],
        parser=parse_list,
        describer=describe_format,
        network: bool = True,
        carve_outs: dict[str, frozenset[str]] | None = None,
    ) -> tuple[set[str], dict[str, int], dict[str, str], _SourceIndex, set[str]]:
        merged: set[str] = set()
        counts: dict[str, int] = {}
        formats: dict[str, str] = {}
        exceptions: set[str] = set()

        enabled: list[tuple[str, str]] = [
            (source.get("name") or source.get("url", "unnamed"), source.get("url"))
            for source in sources
            if source.get("enabled", True) and source.get("url")
        ]
        if not enabled:
            return merged, counts, formats, _SourceIndex(), exceptions

        results: dict[str, tuple[set[str], dict[str, int], set[str]]] = {}
        with ThreadPoolExecutor(max_workers=min(8, len(enabled))) as executor:
            future_to_name = {
                executor.submit(self._fetch_one, name, url, parser, network): name for name, url in enabled
            }
            for future in as_completed(future_to_name):
                results[future_to_name[future]] = future.result()

        # per_source_carve[name][parent] = exceptions in that source that sit
        # under a domain the same source blocks (||example.com^ together with
        # @@||sub.example.com^).
        per_source_carve: dict[str, dict[str, set[str]]] = {}
        for name, _url in enabled:
            domains, format_counts, source_exceptions = results[name]
            counts[name] = len(domains)
            formats[name] = describer(format_counts)
            if source_exceptions:
                merged |= domains - source_exceptions
            else:
                merged |= domains
            exceptions |= source_exceptions
            if carve_outs is not None:
                for exc in source_exceptions:
                    labels = exc.split(".")
                    for i in range(1, len(labels) - 1):
                        parent = ".".join(labels[i:])
                        if parent in domains and parent not in source_exceptions:
                            per_source_carve.setdefault(name, {}).setdefault(parent, set()).add(exc)

        if carve_outs is not None:
            # A carve-out only holds when every source that blocks the parent
            # also excepts that subdomain - an exception never cancels another
            # list's block.
            parents = {p for carve in per_source_carve.values() for p in carve}
            for parent in parents:
                allowed: set[str] | None = None
                for name, _url in enabled:
                    if parent not in results[name][0] or parent in results[name][2]:
                        continue
                    mine = per_source_carve.get(name, {}).get(parent, set())
                    allowed = set(mine) if allowed is None else allowed & mine
                if allowed:
                    carve_outs[parent] = frozenset(allowed)
        domain_source = _SourceIndex((name, results[name][0], results[name][2]) for name, _url in enabled)
        return merged, counts, formats, domain_source, exceptions

    def refresh(self, network: bool = True) -> None:
        with self._refresh_lock:
            signature = self._sources_signature()
            sources = self._config.get("blocklists", "sources", default=[]) or []
            carve_outs: dict[str, frozenset[str]] = {}
            merged, counts, formats, domain_source, _block_exceptions = self._fetch_sources(
                sources, network=network, carve_outs=carve_outs
            )

            allow_sources = self._config.get("blocklists", "allow_sources", default=[]) or []
            allow_merged, allow_counts, allow_formats, _, _allow_exceptions = self._fetch_sources(
                allow_sources, network=network
            )

            alert_sources = self._config.get("alert_rules", "sources", default=[]) or []
            alert_merged, alert_counts, alert_formats, alert_domain_source, _ = self._fetch_sources(
                alert_sources, network=network
            )
            manual_alert_domains = {
                d.strip().rstrip(".").lower() for d in (self._config.get("alert_rules", "domains", default=[]) or [])
                if d.strip()
            }
            alert_merged |= manual_alert_domains
            for domain in manual_alert_domains:
                alert_domain_source.setdefault(domain, "manually added")

            group_blocked: dict[str, frozenset[str]] = {}
            group_domain_source: dict[str, _SourceIndex] = {}
            group_source_counts: dict[str, dict[str, int]] = {}
            group_source_formats: dict[str, dict[str, str]] = {}
            group_carve_outs: dict[str, dict[str, frozenset[str]]] = {}
            for group in self._config.get("client_groups", default=[]) or []:
                group_sources = group.get("blocklist_sources") or []
                if not group_sources:
                    continue
                name = group.get("name", "")
                g_carve: dict[str, frozenset[str]] = {}
                g_merged, g_counts, g_formats, g_domain_source, g_exceptions = self._fetch_sources(
                    group_sources, network=network, carve_outs=g_carve
                )
                group_carve_outs[name] = g_carve
                group_blocked[name] = frozenset(g_merged - g_exceptions)
                group_domain_source[name] = g_domain_source
                group_source_counts[name] = g_counts
                group_source_formats[name] = g_formats

            answer_ip_sources = self._config.get("blocked_answer_ip_sources", default=[]) or []
            answer_ip_merged, answer_ip_counts, answer_ip_formats, answer_ip_source, _ = self._fetch_sources(
                answer_ip_sources, parser=parse_ip_list, describer=describe_ip_format, network=network
            )
            manual_answer_ips = {
                v.strip() for v in (self._config.get("blocked_answer_ips", default=[]) or []) if v.strip()
            }
            answer_ip_merged |= manual_answer_ips
            for value in manual_answer_ips:
                answer_ip_source.setdefault(value, "manually added")
            answer_ip_exact: set[str] = set()
            answer_ip_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
            for value in answer_ip_merged:
                if "/" in value:
                    try:
                        answer_ip_nets.append(ipaddress.ip_network(value, strict=False))
                    except ValueError:
                        continue
                else:
                    answer_ip_exact.add(value)

            with self._lock:
                self._blocked = frozenset(merged)
                self._carve_outs = carve_outs
                self._group_carve_outs = group_carve_outs
                self._source_counts = counts
                self._source_formats = formats
                self._domain_source = domain_source
                self._allowed = frozenset(allow_merged)
                self._allow_source_counts = allow_counts
                self._allow_source_formats = allow_formats
                self._group_blocked = group_blocked
                self._group_domain_source = group_domain_source
                self._group_source_counts = group_source_counts
                self._group_source_formats = group_source_formats
                self._alert_matched = frozenset(alert_merged)
                self._alert_domain_source = alert_domain_source
                self._alert_source_counts = alert_counts
                self._alert_source_formats = alert_formats
                self._answer_ip_exact = frozenset(answer_ip_exact)
                self._answer_ip_nets = answer_ip_nets
                self._answer_ip_source = answer_ip_source
                self._answer_ip_source_counts = answer_ip_counts
                self._answer_ip_source_formats = answer_ip_formats
                self._loaded_signature = signature
                if network:
                    self._last_refresh = time.time()
            self._trim_fetch_cache()
            logger.info(
                "blocklist %s complete: %d blocked domains from %d sources, "
                "%d allow-listed domains from %d sources, %d client group(s) with extra sources, "
                "%d alert-rule domain(s), %d blocked destination IP entries from %d sources",
                "refresh" if network else "warm start from disk cache",
                len(merged), len(counts), len(allow_merged), len(allow_counts), len(group_blocked),
                len(alert_merged), len(answer_ip_exact) + len(answer_ip_nets), len(answer_ip_counts),
            )

    def request_refresh(self) -> None:
        """Reload the lists soon, on a background thread. For changes made in
        the web UI: the request returns at once instead of waiting for every
        list to download. Requests made while a refresh runs are folded into
        one more refresh after it, so the newest config always gets loaded."""
        with self._refresh_request_lock:
            self._refresh_requested = True
            if self._refresh_worker is not None:
                return
            self._refresh_worker = threading.Thread(
                target=self._run_requested_refreshes, name="blocklist-refresh-request", daemon=True
            )
            self._refresh_worker.start()

    def _run_requested_refreshes(self) -> None:
        while True:
            with self._refresh_request_lock:
                if not self._refresh_requested:
                    self._refresh_worker = None
                    return
                self._refresh_requested = False
            try:
                self.refresh()
            except Exception:
                logger.exception("blocklist refresh after a settings change failed")

    def refresh_pending(self) -> bool:
        with self._refresh_request_lock:
            return self._refresh_worker is not None

    def wait_for_refresh(self, timeout: float = 30.0) -> bool:
        """Block until requested refreshes are done (tests, shutdown)."""
        deadline = time.monotonic() + timeout
        while self.refresh_pending():
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.02)
        return True

    def start(self) -> None:
        try:
            self.refresh(network=False)
        except Exception:
            logger.exception("blocklist warm start from disk cache failed")
        self._thread = threading.Thread(target=self._loop, name="blocklist-refresh", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def _sources_signature(self) -> str:
        """Everything in the config that decides which lists get loaded. When
        it changes in another process (e.g. the web UI added a list while this
        is an extra DNS worker), this manager reloads on its own."""
        relevant = {
            "sources": self._config.get("blocklists", "sources", default=[]),
            "allow_sources": self._config.get("blocklists", "allow_sources", default=[]),
            "alert_sources": self._config.get("alert_rules", "sources", default=[]),
            "alert_domains": self._config.get("alert_rules", "domains", default=[]),
            "answer_ip_sources": self._config.get("blocked_answer_ip_sources", default=[]),
            "answer_ips": self._config.get("blocked_answer_ips", default=[]),
            "groups": [
                (g.get("name"), g.get("blocklist_sources"))
                for g in (self._config.get("client_groups", default=[]) or [])
            ],
        }
        return json.dumps(relevant, sort_keys=True, default=str)

    def _loop(self) -> None:
        self.refresh()
        next_refresh = time.monotonic()
        while not self._stop_event.is_set():
            hours = self._config.get("blocklists", "refresh_interval_hours", default=24) or 24
            interval = max(float(hours), 0.25) * 3600
            if self._stop_event.wait(_SIGNATURE_CHECK_SECONDS):
                return
            if time.monotonic() - next_refresh >= interval:
                self.refresh()
                next_refresh = time.monotonic()
            elif self._sources_signature() != self._loaded_signature:
                self.refresh()
