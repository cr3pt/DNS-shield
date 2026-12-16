# Stage 15: initialize healthcheck TLS only for HTTPS

Avoid creating an unused SSL context on successful HTTP healthchecks. Preserve localhost endpoints, timeout and HTTPS fallback; no changes to TLS policy or healthcheck frequency. No measured performance gains.
