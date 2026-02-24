"""Tests for enhanced analysis modules."""
import asyncio

import pytest

from scamshot.core.pipeline import analyze_email
from scamshot.core.signals.html_analysis import analyze_html_structure
from scamshot.core.signals.threat_intel import check_known_malicious_patterns
from scamshot.core.signals.domain_analysis import quick_domain_risk_check
from scamshot.core.signals.advanced_content import analyze_advanced_content, quick_content_check
from scamshot.core.signals.attachment_analysis import analyze_attachment
from scamshot.core.signals.header_analysis import analyze_email_headers


class TestHtmlAnalysis:
    """Test HTML structure analysis."""
    
    def test_detect_hidden_text(self):
        """Test detection of hidden text via CSS."""
        html = '<div style="display: none;">Hidden password request</div><p>Visible text</p>'
        result = analyze_html_structure(html, "")
        
        assert any("hidden" in f.lower() for f in result.flags)
        assert result.risk_score_contribution > 0
    
    def test_detect_zero_width_chars(self):
        """Test detection of zero-width characters (used for obfuscation)."""
        # Text with zero-width space
        html = '<p>Click\u200bhere\u200bto\u200bverify</p>'
        result = analyze_html_structure(html, "")
        
        assert "zero_width_characters" in result.flags
    
    def test_detect_ip_address_url(self):
        """Test detection of IP address URLs."""
        html = '<a href="http://192.168.1.1/login">Click here</a>'
        result = analyze_html_structure(html, "")
        
        assert "ip_address_in_url" in result.flags
    
    def test_clean_html_passes(self):
        """Test that clean HTML has no flags."""
        html = '<p>Hello, how are you?</p>'
        result = analyze_html_structure(html, "Hello, how are you?")
        
        # Clean HTML should have minimal flags
        assert result.risk_score_contribution < 10


class TestThreatIntelligence:
    """Test threat intelligence checks."""
    
    def test_malicious_pattern_detection(self):
        """Test detection of known malicious domain patterns."""
        # Typosquatting patterns
        assert check_known_malicious_patterns("paypal1.com")  # number added
        assert check_known_malicious_patterns("paypal-verify.com")  # impersonation
        assert check_known_malicious_patterns("g00gle.com")  # 0's for o's
        
        # Suspicious TLD
        assert check_known_malicious_patterns("bank-secure.tk")
        assert check_known_malicious_patterns("login.ml")
    
    def test_legitimate_domain_passes(self):
        """Test that legitimate domains pass."""
        assert not check_known_malicious_patterns("google.com")
        assert not check_known_malicious_patterns("microsoft.com")
        assert not check_known_malicious_patterns("amazon.com")
        assert not check_known_malicious_patterns("paypal.com")


class TestDomainAnalysis:
    """Test domain age analysis."""
    
    def test_suspicious_tld_detection(self):
        """Test detection of suspicious TLDs."""
        result = quick_domain_risk_check("scam-domain.tk")
        
        assert result["risk_level"] in ("high", "medium")
        assert any("free" in f.lower() or "tld" in f.lower() for f in result["flags"])
    
    def test_brand_in_subdomain(self):
        """Test detection of brand names in subdomains."""
        result = quick_domain_risk_check("paypal.evil.com")
        
        assert result["risk_level"] in ("high", "medium")
        assert any("brand" in f.lower() for f in result["flags"])
    
    def test_long_domain_detection(self):
        """Test detection of very long domains."""
        result = quick_domain_risk_check("verify-your-account-immediately-to-avoid-suspension.com")
        
        assert "very_long_domain" in result["flags"]


class TestAdvancedContent:
    """Test advanced content analysis."""
    
    def test_phishing_template_detection(self):
        """Test detection of phishing templates."""
        text = (
            "Your PayPal account has been suspended due to unusual activity. "
            "Please verify your account immediately to avoid permanent suspension. "
            "Click the link to confirm your identity."
        )
        result = analyze_advanced_content(text, "Urgent: Account Suspended")
        
        # Should match PayPal phishing template
        assert len(result.template_match.matched_templates) > 0 or len(result.template_match.matched_phrases) > 0
    
    def test_social_engineering_detection(self):
        """Test detection of social engineering tactics."""
        text = (
            "URGENT: Your account will be CLOSED within 24 hours! "
            "You must verify immediately or lose all access permanently. "
            "This is your FINAL WARNING from the Security Team."
        )
        result = analyze_advanced_content(text, "Final Warning")
        
        # Should detect urgency and fear
        assert result.social_engineering.urgency_score > 0
        assert result.social_engineering.fear_score > 0
        assert "urgency" in result.social_engineering.tactics_detected
    
    def test_legitimate_content_low_score(self):
        """Test that legitimate content has low scores."""
        text = (
            "Hi John, just wanted to remind you about our team meeting tomorrow. "
            "Please bring your quarterly report. See you at 2pm in the conference room."
        )
        result = analyze_advanced_content(text, "Meeting Reminder")
        
        assert result.social_engineering.urgency_score < 3
        assert result.social_engineering.fear_score < 3
        assert len(result.template_match.matched_templates) == 0


class TestAttachmentAnalysis:
    """Test attachment analysis."""
    
    def test_executable_detection(self):
        """Test detection of executable files."""
        result = analyze_attachment("invoice.exe", "application/octet-stream", b"MZ" + b"\x00" * 100)
        
        assert result.is_executable
        assert result.is_suspicious
        assert result.risk_score > 30
    
    def test_double_extension_detection(self):
        """Test detection of double extensions."""
        result = analyze_attachment("document.pdf.exe", "application/octet-stream", b"MZ" + b"\x00" * 100)
        
        assert result.has_double_extension
        assert result.is_suspicious
    
    def test_safe_attachment(self):
        """Test that safe attachments pass."""
        result = analyze_attachment("report.pdf", "application/pdf", b"%PDF-1.4" + b"\x00" * 100)
        
        assert not result.is_executable
        assert not result.is_suspicious or result.risk_score < 10


class TestHeaderAnalysis:
    """Test email header anomaly detection."""
    
    def test_missing_headers_detection(self):
        """Test detection of missing essential headers."""
        headers = {
            "from": ["test@example.com"],
            # Missing date, message-id, etc.
        }
        result = analyze_email_headers(headers, [])
        
        assert any("missing" in f.lower() for f in result.flags)
    
    def test_multiple_from_detection(self):
        """Test detection of multiple From headers (spoofing indicator)."""
        headers = {
            "from": ["alice@example.com", "bob@example.com"],
            "date": ["Wed, 31 Dec 2025 10:00:00 +0000"],
        }
        result = analyze_email_headers(headers, [])
        
        assert "multiple_from_headers" in result.flags


class TestIntegration:
    """Integration tests for full enhanced analysis."""
    
    def test_phishing_email_high_score_with_enhanced(self):
        """Test that a phishing email gets high score with enhanced analysis."""
        raw = (
            "From: PayPal Security <security@gmail.com>\n"
            "Reply-To: verify@scam.tk\n"
            "Subject: URGENT: Verify your account NOW\n\n"
            "<html><body style='display:none'>hidden tracking</body></html>\n"
            "Your account has been suspended! Click here immediately: "
            "http://paypal-verify.tk/login?user=abc123\n"
            "You will lose all access if you don't act within 24 hours."
        )
        report = asyncio.run(analyze_email(raw=raw, enhanced_analysis=True))
        
        # Should have high risk
        assert report.risk_score >= 50
        assert report.risk_band in ("medium", "high")
        
        # Should have enhanced analysis results
        assert report.meta.enhanced_analysis_enabled
        assert len(report.meta.modules_run) > 1
    
    def test_legitimate_email_reasonable_score(self):
        """Test that a legitimate email has reasonable score."""
        raw = (
            "From: Alice <alice@company.com>\n"
            "To: bob@company.com\n"
            "Subject: Quarterly report\n"
            "Date: Wed, 31 Dec 2025 10:00:00 +0000\n"
            "Message-ID: <msg123@company.com>\n"
            "MIME-Version: 1.0\n"
            "Authentication-Results: mx.company.com; spf=pass; dkim=pass; dmarc=pass\n\n"
            "Hi Bob,\n\n"
            "Please find attached the quarterly report for your review.\n\n"
            "Best regards,\nAlice"
        )
        report = asyncio.run(analyze_email(raw=raw, enhanced_analysis=True))
        
        # Well-formed email should not be high risk
        assert report.risk_score < 50

