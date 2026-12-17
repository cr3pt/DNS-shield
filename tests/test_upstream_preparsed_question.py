from dnslib import DNSRecord

from app.upstream import _check_response, _check_response_question, _question_of


def test_preparsed_question_preserves_validation():
    query = DNSRecord.question("Example.com")
    wire = query.pack()
    sent = _question_of(wire)
    valid = query.reply()
    wrong_id = query.reply()
    wrong_id.header.id ^= 1
    other = DNSRecord.question("other.example").reply()
    other.header.id = query.header.id
    lower = DNSRecord.question("example.com").reply()
    lower.header.id = query.header.id
    for response, expected in (
        (valid.pack(), "ok"),
        (wrong_id.pack(), "mismatch"),
        (other.pack(), "mismatch"),
        (lower.pack(), "case"),
        (wire, "mismatch"),
        (b"", "mismatch"),
    ):
        assert _check_response(wire, response) == expected
        assert _check_response_question(wire, response, sent) == expected
