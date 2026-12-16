from app.blocklist import BlocklistManager


class Config:
    version = 1

    def __init__(self):
        self.groups = []

    def get(self, *keys, default=None):
        return self.groups if keys == ("client_groups",) else default


def test_empty_groups_skip_identity_lookup_and_invalidate_on_change(tmp_path, monkeypatch):
    config = Config()
    manager = BlocklistManager(config, tmp_path)
    calls = []
    monkeypatch.setattr(manager, "mac_for", lambda ip: calls.append(ip))
    monkeypatch.setattr(manager, "_client_hostname", lambda ip: calls.append(ip))
    assert manager.group_for("192.0.2.1") is None
    assert calls == []
    group = {"name": "test", "match": ["192.0.2.1"]}
    config.groups = [group]
    config.version += 1
    assert manager.group_for("192.0.2.1") is group
    assert len(calls) == 2
