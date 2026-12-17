# Stage 12: cache persistence

Write entries individually in the existing versioned JSON format, preserving snapshot order and atomic replacement. Skip expired entries before decoding resource records on restore. The snapshot and JSON input still occupy memory; this change removes the full encoded output list, not all temporary allocations. TTL, policy variants and DNSSEC behavior are unchanged. No measured performance gains are claimed.
