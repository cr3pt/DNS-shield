# Queued DNS request cancellation

Executor shutdown cancels queued futures without running their handlers. Close those requests and release their semaphore slots in a cancellation-only callback. Running and completed requests retain their existing cleanup path. Queue limits and DNS policy remain unchanged. The callback adds a small per-request allocation; no performance gain is claimed.
