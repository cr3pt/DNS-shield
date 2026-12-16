from app import healthcheck


class Response:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_http_healthcheck_avoids_tls_context(monkeypatch):
    def forbidden(*args):
        raise AssertionError("TLS context should not be created")
    monkeypatch.setattr(healthcheck.ssl, "SSLContext", forbidden)
    monkeypatch.setattr(healthcheck.urllib.request, "urlopen", lambda *args, **kwargs: Response())
    healthcheck.main()


def test_https_healthcheck_fallback(monkeypatch):
    calls = []

    def open_url(url, *, timeout, context):
        calls.append(url)
        if url.startswith("http:"):
            raise OSError("HTTP disabled")
        assert context is not None
        return Response()

    monkeypatch.setattr(healthcheck.urllib.request, "urlopen", open_url)
    healthcheck.main()
    assert calls == list(healthcheck._URLS)
