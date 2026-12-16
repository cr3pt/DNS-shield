# SPDX-License-Identifier: BSD-3-Clause AND LicenseRef-Commons-Clause
import ipaddress

from app.blocklist import BlocklistManager


def test_empty_cidr_rules_skip_address_parsing(tmp_path, monkeypatch):
    manager = BlocklistManager(None, tmp_path)
    manager._answer_ip_exact = frozenset({"192.0.2.7"})

    def unexpected_parse(value):
        raise AssertionError("address parsing is unnecessary without networks")

    monkeypatch.setattr(ipaddress, "ip_address", unexpected_parse)
    assert manager.answer_ip_blocked("192.0.2.7") == "192.0.2.7"
    assert manager.answer_ip_blocked("192.0.2.8") is None
    assert manager.answer_ip_blocked("invalid") is None


def test_nonempty_cidr_rules_still_check_ipv4_and_ipv6(tmp_path):
    manager = BlocklistManager(None, tmp_path)
    manager._answer_ip_nets = [
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("2001:db8::/32"),
    ]
    assert manager.answer_ip_blocked("192.0.2.8") == "192.0.2.0/24"
    assert manager.answer_ip_blocked("2001:db8::1") == "2001:db8::/32"
    assert manager.answer_ip_blocked("198.51.100.1") is None
    assert manager.answer_ip_blocked("invalid") is None
