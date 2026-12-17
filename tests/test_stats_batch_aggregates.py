# SPDX-License-Identifier: BSD-3-Clause AND LicenseRef-Commons-Clause
from app.stats import Stats


def test_batch_aggregates_match_existing_helpers():
    rows = [
        (7201.0, "example.org", "A", "192.0.2.1", 1, "blocked"),
        (3601.0, "example.org", "A", "192.0.2.1", 0, None),
        (7202.0, "example.org", "A", "192.0.2.1", 1, "blocked"),
        (7203.0, "example.org", "AAAA", "192.0.2.2", 0, ""),
        (3601.0, "example.org", "A", "192.0.2.1", 0, ""),
    ]
    assert Stats._batch_aggregates(rows) == (
        Stats._hourly_counts(rows),
        Stats._client_spans(rows),
    )
    assert Stats._batch_aggregates([]) == ([], [])
