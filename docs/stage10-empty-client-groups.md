# Stage 10: skip identity lookup for empty client groups

Skip MAC and hostname lookup in group matching only when no groups are configured. Preserve versioned cache invalidation and all matching when groups exist. No measured performance gains.
