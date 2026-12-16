from app.dns_cache import DNSCache


class Config:
    generation = 0

    def get(self, *keys, default=None):
        dns = {"cache_generation": self.generation, "cache_enabled": True}
        return dns if keys == ("dns",) else dns.get(keys[-1], default)


def test_stats_syncs_generation_without_recursive_lock():
    import threading

    config = Config()
    cache = DNSCache(config)
    config.generation = 1
    result = []
    worker = threading.Thread(target=lambda: result.append(cache.stats()), daemon=True)
    worker.start()
    worker.join(timeout=2)
    assert not worker.is_alive()
    assert result[0]["enabled"] is True
    assert cache._generation == 1
