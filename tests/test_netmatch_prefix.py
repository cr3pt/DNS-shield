import pytest

from app.netmatch import client_matches


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        ("MAC:AA:BB:CC:DD:EE:FF", True),
        ("HoSt:*.example.org", True),
        ("HOST:other.example.org", False),
        ("192.0.2.0/24", True),
        ("192.0.3.0/24", False),
        ("2001:db8::/32", False),
        ("192.0.2.1", True),
    ],
)
def test_client_pattern_dispatch(pattern, expected):
    assert client_matches(
        "192.0.2.1", pattern, mac="aa:bb:cc:dd:ee:ff", hostname="pc.example.org."
    ) is expected
