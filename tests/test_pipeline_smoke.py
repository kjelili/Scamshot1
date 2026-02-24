import asyncio

from scamshot.core.pipeline import analyze_email


def test_pipeline_smoke_raw():
    raw = (
        "From: PayPal <security@paypa1.com>\n"
        "Reply-To: help@paypa1.com\n"
        "Subject: URGENT - Verify your account\n\n"
        "Please verify your account immediately: https://example.com/login\n"
    )
    report = asyncio.run(analyze_email(raw=raw))
    assert 0 <= report.risk_score <= 100
    assert report.verdict in {"safe", "suspicious", "phishing-likely"}


