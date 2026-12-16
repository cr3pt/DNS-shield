# Stage 12: persisted cache capacity

Apply `dns.cache_max_entries` while restoring persisted entries, retaining the most recent valid entries in saved LRU order. Zero capacity skips restoration. Existing TTL, negative response representation, policy variants and DNSSEC filtering remain unchanged. The JSON file is still loaded as a whole; this bounds retained entries, not peak JSON decoding memory. No measured performance gains are claimed.
