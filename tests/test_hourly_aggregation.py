from app.stats import Stats


def test_hourly_counts_preserves_keys_and_order():
    rows = [
        (3599.9, "a.example", "A", "client", 0, None, "unused"),
        (0.0, "a.example", "A", "client", 0, "", "other"),
        (3600.0, "a.example", "A", "client", 0, None),
        (1.0, "a.example", "AAAA", "client", 1, "blocked"),
    ]
    assert Stats._hourly_counts(rows) == [
        (0, "client", "a.example", "A", 0, "", 2),
        (1, "client", "a.example", "A", 0, "", 1),
        (0, "client", "a.example", "AAAA", 1, "blocked", 1),
    ]
    assert Stats._hourly_counts([]) == []
