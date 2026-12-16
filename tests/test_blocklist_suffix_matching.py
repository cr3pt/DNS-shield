from app.blocklist import BlocklistManager


def test_suffix_matching_preserves_specificity_and_boundaries():
    domains = frozenset({"example.com", "sub.example.com", "com"})
    assert BlocklistManager._find_match("a.sub.example.com", domains) == "sub.example.com"
    assert BlocklistManager._find_match("notexample.com", frozenset({"example.com"})) is None
    assert BlocklistManager._find_match("example.com", frozenset()) is None


def test_block_suffix_matching_preserves_carve_out_fallback():
    domains = frozenset({"example.com", "com"})
    carve = {"example.com": frozenset({"sub.example.com"})}
    match = BlocklistManager._find_block_match
    assert match("a.sub.example.com", domains, carve) == "com"
    assert match("sub.example.com", frozenset({"example.com"}), carve) is None
    assert match("notsub.example.com", domains, carve) == "example.com"
    assert match("example.com", domains, carve) == "example.com"
    assert match("example.com", frozenset(), carve) is None
