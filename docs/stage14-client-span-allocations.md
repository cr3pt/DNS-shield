# Stage 14: client spans

Avoid starred unpacking and redundant tuple replacement for timestamps inside existing client spans. Preserve first-seen ordering and min/max for finite query timestamps. No change to SQLite transactions or schema. Performance not measured.
