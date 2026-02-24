from scamshot.core.signals.content_rules import analyze_content_rules


def test_credential_capture_patterns():
    text = "Please verify your account immediately by clicking the link."
    result = analyze_content_rules(text)
    assert "credential_capture" in result.flags or "credential_request" in result.flags


def test_urgency_consequence_combo():
    text = "URGENT: Your account will be suspended if you don't act now. Click here immediately."
    result = analyze_content_rules(text)
    assert "urgency_consequence_combo" in result.flags


def test_artifacts_requested():
    text = "Please provide your credit card number and bank account details."
    result = analyze_content_rules(text)
    assert "card" in result.artifacts_requested
    assert "bank" in result.artifacts_requested


def test_payment_request():
    text = "Send bitcoin to this address or buy gift cards."
    result = analyze_content_rules(text)
    assert "payment_request" in result.flags
    assert "crypto" in result.artifacts_requested or "gift_card" in result.artifacts_requested

