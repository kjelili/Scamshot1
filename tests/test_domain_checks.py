from scamshot.core.signals.domain_checks import (
    check_display_name_impersonation,
    is_free_email_provider,
)


def test_display_name_impersonation():
    # PayPal Support from gmail
    flags = check_display_name_impersonation("PayPal Support <support@gmail.com>", "gmail.com")
    assert len(flags) > 0
    assert any("PayPal" in f or "impersonation" in f.lower() for f in flags)


def test_display_name_impersonation_legitimate():
    # PayPal Support from paypal.com (legitimate)
    flags = check_display_name_impersonation("PayPal Support <support@paypal.com>", "paypal.com")
    assert len(flags) == 0


def test_is_free_email_provider():
    assert is_free_email_provider("gmail.com")
    assert is_free_email_provider("yahoo.com")
    assert not is_free_email_provider("example.com")
    assert not is_free_email_provider(None)

