# Transport and container optimization

UDP forwarding parses the sent question once per exchange, retaining the transaction ID, QR, question type/class, exact-case checks and TCP fallback. The Docker healthcheck uses exec form to avoid an intermediate shell; the probe, interval, timeout and start period remain unchanged. No measured performance or energy gains are claimed.
