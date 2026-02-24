"""ScamShot integrations module."""
from .webhook import (
    WebhookClient,
    WebhookConfig,
    WebhookFormat,
    AlertPayload,
    AlertSeverity,
    create_alert_from_report,
)
from .pdf_report import (
    generate_pdf_report,
    generate_pdf_base64,
    REPORTLAB_AVAILABLE,
)

__all__ = [
    "WebhookClient",
    "WebhookConfig", 
    "WebhookFormat",
    "AlertPayload",
    "AlertSeverity",
    "create_alert_from_report",
    "generate_pdf_report",
    "generate_pdf_base64",
    "REPORTLAB_AVAILABLE",
]

