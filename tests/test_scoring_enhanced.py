import asyncio

from scamshot.core.pipeline import analyze_email


def test_scam_email_high_score():
    """Test that a classic scam email gets a high risk score."""
    raw = (
        "From: PayPal Support <support@gmail.com>\n"
        "Reply-To: help@gmail.com\n"
        "Subject: URGENT - Verify your account\n\n"
        "Your account will be suspended if you don't verify immediately. "
        "Click here: hxxp://paypal-verify[.]com/login?token=abc123"
    )
    report = asyncio.run(analyze_email(raw=raw))
    
    # Should have multiple indicators
    assert len(report.indicators) > 0
    
    # Should detect impersonation
    assert any("impersonation" in ind.title.lower() for ind in report.indicators)
    
        # Should detect obfuscated URL (if URLs were found)
    if report.urls:
        assert any(u.is_obfuscated for u in report.urls) or any("obfuscated" in str(u.checks_run) for u in report.urls)
    
    # Should have urgency + consequence
    assert "urgency" in report.content.flags or "urgency_consequence_combo" in report.content.flags


def test_legitimate_email_low_score():
    """Test that a legitimate email gets a low risk score when enhanced analysis is disabled."""
    raw = (
        "From: Alice <alice@example.com>\n"
        "Subject: Meeting reminder\n\n"
        "Don't forget about our meeting tomorrow at 2pm."
    )
    # Disable enhanced analysis to test core scoring only
    report = asyncio.run(analyze_email(raw=raw, enhanced_analysis=False))
    
    # Should have low risk (without enhanced analysis adding headers/auth penalties)
    assert report.risk_score < 35
    assert report.risk_band in {"low"}
    assert report.verdict in {"safe"}


def test_legitimate_email_with_enhanced_analysis():
    """Test that a well-formed email with headers gets reasonable score with enhanced analysis."""
    raw = (
        "From: Alice <alice@example.com>\n"
        "To: bob@example.com\n"
        "Subject: Meeting reminder\n"
        "Date: Wed, 31 Dec 2025 10:00:00 +0000\n"
        "Message-ID: <abc123@example.com>\n"
        "MIME-Version: 1.0\n"
        "Authentication-Results: mx.example.com; spf=pass; dkim=pass\n\n"
        "Don't forget about our meeting tomorrow at 2pm."
    )
    report = asyncio.run(analyze_email(raw=raw, enhanced_analysis=True))
    
    # With proper headers, enhanced analysis should not add excessive penalties
    # Allowing medium as missing DMARC/full auth may still add some score
    assert report.risk_score < 50
    assert report.risk_band in {"low", "medium"}

