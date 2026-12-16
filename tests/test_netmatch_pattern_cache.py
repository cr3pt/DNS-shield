# SPDX-License-Identifier: BSD-3-Clause AND LicenseRef-Commons-Clause
from app.netmatch import best_matching_group, ip_matches, pattern_specificity


def test_cached_patterns_preserve_ip_matching():
    for _ in range(2):
        assert ip_matches("192.0.2.7", "192.0.2.99/24")
        assert not ip_matches("192.0.3.7", "192.0.2.99/24")
        assert ip_matches("2001:db8::1", "2001:0db8:0:0:0:0:0:1")
        assert not ip_matches("2001:db8::1", "192.0.2.0/24")
        assert ip_matches("invalid", "invalid")
        assert not ip_matches("invalid", "192.0.2.0/24")
        assert pattern_specificity("192.0.2.7/32") == (5, 0)
        assert pattern_specificity("2001:db8::/64") == (1, 64)
        assert pattern_specificity("invalid") == (3, 0)


def test_group_priority_and_ties_are_unchanged():
    broad = {"match": ["192.0.2.0/24"]}
    narrow = {"match": ["192.0.2.0/28"]}
    tied = {"match": ["192.0.2.0/28"]}
    exact = {"match": ["192.0.2.7"]}
    assert best_matching_group([broad, narrow, tied], "192.0.2.7") is narrow
    assert best_matching_group([broad, narrow, exact], "192.0.2.7") is exact
    assert best_matching_group([broad, narrow], "192.0.3.7") is None
