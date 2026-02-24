from scamshot.core.signals.url_checks import (
    extract_urls,
    has_suspicious_path,
    has_suspicious_query,
    is_obfuscated_url,
    is_url_shortener,
    url_domain,
)


def test_extract_urls_from_text():
    text = "Click https://example.com/path and http://test.org."
    urls = extract_urls(text)
    assert "https://example.com/path" in urls
    assert "http://test.org" in urls


def test_extract_obfuscated_urls():
    text = "Visit hxxp://example.com and https://example[.]com/test"
    urls = extract_urls(text)
    assert "http://example.com" in urls
    assert "https://example.com/test" in urls


def test_url_domain():
    assert url_domain("https://example.com/a") == "example.com"


def test_is_obfuscated_url():
    assert is_obfuscated_url("hxxp://example.com")
    assert is_obfuscated_url("https://example[.]com")
    assert not is_obfuscated_url("https://example.com")


def test_has_suspicious_path():
    assert has_suspicious_path("https://example.com/login")
    assert has_suspicious_path("https://example.com/verify-account")
    assert not has_suspicious_path("https://example.com/about")


def test_has_suspicious_query():
    assert has_suspicious_query("https://example.com?token=abc")
    assert has_suspicious_query("https://example.com?verify=123")
    assert not has_suspicious_query("https://example.com?page=1")


def test_is_url_shortener():
    assert is_url_shortener("bit.ly")
    assert is_url_shortener("tinyurl.com")
    assert not is_url_shortener("example.com")


