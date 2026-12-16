import threading

import pytest

from app.dns_server import _BoundedPoolMixIn


class Server(_BoundedPoolMixIn):
    def finish_request(self, request, client_address):
        pass

    def shutdown_request(self, request):
        raise OSError("cleanup failed")


def test_cleanup_failure_releases_pool_slot():
    slots = threading.BoundedSemaphore(1)
    assert slots.acquire(blocking=False)
    with pytest.raises(OSError, match="cleanup failed"):
        Server()._handle_pooled(None, None, slots)
    assert slots.acquire(blocking=False)
    slots.release()
