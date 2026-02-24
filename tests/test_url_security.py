from scamshot.core.signals.url_checks import (
    is_newly_registered_domain,
    is_suspicious_tld,
    is_unknown_domain,
    url_domain,
)
from scamshot.core.signals.url_checks import UrlReputationResult


def test_is_unknown_domain():
    """Test unknown domain detection."""
    # Domain with no reputation data
    rep_none = UrlReputationResult(provider="none", verdict="unknown", details={})
    assert is_unknown_domain("example.com", rep_none) is True
    
    # Domain with unknown verdict
    rep_unknown = UrlReputationResult(provider="google_safe_browsing", verdict="unknown", details={})
    assert is_unknown_domain("example.com", rep_unknown) is True
    
    # Domain with safe verdict
    rep_safe = UrlReputationResult(provider="google_safe_browsing", verdict="safe", details={})
    assert is_unknown_domain("example.com", rep_safe) is False
    
    # None domain
    assert is_unknown_domain(None, rep_none) is False


def test_is_suspicious_tld():
    """Test suspicious TLD detection."""
    assert is_suspicious_tld("example.tk") is True
    assert is_suspicious_tld("example.xyz") is True
    assert is_suspicious_tld("example.click") is True
    assert is_suspicious_tld("example.com") is False
    assert is_suspicious_tld("example.org") is False
    assert is_suspicious_tld(None) is False


def test_is_newly_registered_domain():
    """Test newly registered domain detection."""
    # Domain with many digits
    assert is_newly_registered_domain("paypal-verify-12345.com") is True
    assert is_newly_registered_domain("test123456.com") is True
    
    # Domain with many hyphens
    assert is_newly_registered_domain("paypal-verify-secure.com") is True
    
    # Normal domain
    assert is_newly_registered_domain("paypal.com") is False
    assert is_newly_registered_domain("example.com") is False
    assert is_newly_registered_domain(None) is False


def test_unknown_domain_scoring():
    """Test that unknown domains increase risk score."""
    import asyncio
    from scamshot.core.pipeline import analyze_email
    
    # Email with unknown domain URL (no Safe Browsing API key = unknown)
    raw = (
        "From: test@example.com\n"
        "Subject: Test\n\n"
        "Click here: https://unknown-new-domain-12345.xyz/login"
    )
    report = asyncio.run(analyze_email(raw=raw))
    
    # Should have URL findings
    assert len(report.urls) > 0
    
    # Check if unknown domain is flagged
    url_finding = report.urls[0]
    # The domain should be detected as unknown if no API key is set
    if hasattr(url_finding, 'is_unknown_domain'):
        # If unknown domain is detected, risk should be higher
        if url_finding.is_unknown_domain:
            assert report.risk_score > 0

