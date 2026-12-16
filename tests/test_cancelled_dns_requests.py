from concurrent.futures import Future
from threading import BoundedSemaphore

from app.dns_server import _BoundedPoolMixIn


def test_cancelled_queued_request_releases_slot():
    class Server(_BoundedPoolMixIn):
        def shutdown_request(self, request):
            closed.append(request)

    closed = []
    slots = BoundedSemaphore(1)
    assert slots.acquire(blocking=False)
    future = Future()
    server = Server()
    future.add_done_callback(
        lambda done: server._cleanup_cancelled_request(done, "request", slots)
    )
    assert future.cancel()
    assert closed == ["request"]
    assert slots.acquire(blocking=False)


def test_completed_request_is_not_cleaned_twice():
    class Server(_BoundedPoolMixIn):
        def shutdown_request(self, request):
            raise AssertionError("duplicate cleanup")

    future = Future()
    future.set_result(None)
    Server()._cleanup_cancelled_request(future, "request", BoundedSemaphore(1))
