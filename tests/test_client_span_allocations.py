from app.stats import Stats


def test_client_spans_out_of_order():
    rows = [(ts, "example.org", "A", client, 0, "") for ts, client in [
        (5, "a"), (2, "b"), (3, "a"), (8, "a"), (4, "a"), (2, "b"),
    ]]
    assert Stats._client_spans(rows) == [("a", 3, 8), ("b", 2, 2)]
    assert Stats._client_spans([]) == []
