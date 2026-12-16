from app.upstream_stats import UpstreamStats


def test_average_latency_ignores_failures(monkeypatch):
    stats = UpstreamStats.__new__(UpstreamStats)
    monkeypatch.setattr(stats, "_entries", lambda upstream: [(1, 0.125, True), (2, 9.0, False), (3, 0.375, True)])
    assert stats.average_latency("example") == 0.25
    monkeypatch.setattr(stats, "_entries", lambda upstream: [(1, 9.0, False)])
    assert stats.average_latency("example") is None
