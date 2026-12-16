# Stage 14: hourly aggregation

Read only the six fields used by hourly aggregation instead of allocating an unused starred-unpacking list per row. Preserve grouping keys, insertion order, reason normalization, and SQLite transaction boundaries. Internal query rows are tuples with at least six fields. No performance measurements or deployment performed.
