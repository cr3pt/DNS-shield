# Stage 12: avoid recursive cache stats lock

Synchronize cache generation before acquiring the stats snapshot lock; avoids self-deadlock when configuration requests a flush. No change to policy variants, TTL or DNSSEC filtering.
