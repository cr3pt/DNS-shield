# Stage 14: batch aggregation

Compute hourly counts and client spans in one traversal before the first SQLite write, reducing work inside the write transaction. Raw rows and both aggregates still commit together; retry, queue limits, filtering and schema remain unchanged. The two existing helper methods are retained as regression references. Both aggregate lists coexist briefly, so peak temporary memory may increase. No measured performance gain is claimed.
