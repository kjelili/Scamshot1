from scamshot.core.email_parse import extract_domains_from_header, parse_email_raw


def test_extract_domains_from_header():
    h = 'Alice <alice@example.com>, "Bob" <bob@test.org>'
    assert extract_domains_from_header(h) == ["example.com", "test.org"]


def test_parse_email_raw_basic():
    raw = "From: Alice <alice@example.com>\nSubject: Hello\n\nThis is a test."
    p = parse_email_raw(raw)
    assert p.subject == "Hello"
    assert "This is a test." in p.body_text


