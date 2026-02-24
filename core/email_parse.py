from __future__ import annotations

import re
from dataclasses import dataclass
from email import policy
from email.message import EmailMessage, Message
from email.parser import BytesParser, Parser
from typing import Dict, List, Optional, Tuple

import html2text


@dataclass(frozen=True)
class ParsedEmail:
    raw: str
    subject: str
    from_header: str
    reply_to: str
    return_path: str
    date: str
    message_id: str
    received: List[str]
    received_headers: List[str]  # Alias for received, used by enhanced analysis
    authentication_results: List[str]
    headers: Dict[str, List[str]]
    body_text: str
    body_html: str
    display_name: Optional[str] = None  # Display name from From header (e.g., "PayPal Support")


_WS_RE = re.compile(r"[ \t]+")


def _get_all(msg: Message, name: str) -> List[str]:
    values = msg.get_all(name, failobj=[])
    return [str(v).strip() for v in values if str(v).strip()]


def _get_first(msg: Message, name: str) -> str:
    values = _get_all(msg, name)
    return values[0] if values else ""


def _extract_bodies(msg: Message) -> Tuple[str, str]:
    """Return (text_plain, text_html)."""
    text_plain_parts: List[str] = []
    text_html_parts: List[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            ctype = part.get_content_type()
            disp = (part.get_content_disposition() or "").lower()
            if disp == "attachment":
                continue
            try:
                payload = part.get_content()
            except Exception:
                payload = part.get_payload(decode=True)
                if isinstance(payload, (bytes, bytearray)):
                    try:
                        payload = payload.decode(errors="replace")
                    except Exception:
                        payload = ""
            if not isinstance(payload, str):
                continue
            if ctype == "text/plain":
                text_plain_parts.append(payload)
            elif ctype == "text/html":
                text_html_parts.append(payload)
    else:
        ctype = msg.get_content_type()
        try:
            payload = msg.get_content()
        except Exception:
            payload = msg.get_payload(decode=True)
            if isinstance(payload, (bytes, bytearray)):
                try:
                    payload = payload.decode(errors="replace")
                except Exception:
                    payload = ""
        if isinstance(payload, str):
            if ctype == "text/plain":
                text_plain_parts.append(payload)
            elif ctype == "text/html":
                text_html_parts.append(payload)

    text_plain = "\n".join(p for p in text_plain_parts if p.strip()).strip()
    text_html = "\n".join(p for p in text_html_parts if p.strip()).strip()
    return text_plain, text_html


def _html_to_text(html: str) -> str:
    if not html:
        return ""
    h = html2text.HTML2Text()
    h.ignore_links = False
    h.ignore_images = True
    h.body_width = 0
    return h.handle(html).strip()


def parse_email_raw(raw: str) -> ParsedEmail:
    """Parse raw RFC822 email string."""
    msg: EmailMessage = Parser(policy=policy.default).parsestr(raw)  # type: ignore[assignment]
    return _normalize(msg, raw)


def parse_email_eml_bytes(eml_bytes: bytes) -> ParsedEmail:
    """Parse raw .eml bytes."""
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(eml_bytes)  # type: ignore[assignment]
    raw = eml_bytes.decode(errors="replace")
    return _normalize(msg, raw)


def _normalize(msg: Message, raw: str) -> ParsedEmail:
    headers: Dict[str, List[str]] = {}
    for (k, v) in msg.items():
        key = str(k).strip()
        val = _WS_RE.sub(" ", str(v).strip())
        headers.setdefault(key.lower(), []).append(val)

    text_plain, text_html = _extract_bodies(msg)
    body_text = text_plain.strip() or _html_to_text(text_html)
    
    received_list = _get_all(msg, "Received")
    from_header = _get_first(msg, "From")
    
    # Extract display name from From header
    display_name = extract_display_name(from_header)

    return ParsedEmail(
        raw=raw,
        subject=_get_first(msg, "Subject"),
        from_header=from_header,
        reply_to=_get_first(msg, "Reply-To"),
        return_path=_get_first(msg, "Return-Path"),
        date=_get_first(msg, "Date"),
        message_id=_get_first(msg, "Message-ID"),
        received=received_list,
        received_headers=received_list,  # Same data, used by enhanced analysis
        authentication_results=_get_all(msg, "Authentication-Results"),
        headers=headers,
        body_text=body_text,
        body_html=text_html,
        display_name=display_name,
    )


_EMAIL_ADDR_RE = re.compile(r"([A-Z0-9._%+-]+)@([A-Z0-9.-]+\.[A-Z]{2,})", re.IGNORECASE)


def extract_domains_from_header(header_value: str) -> List[str]:
    """Extract domains from a header string containing email addresses."""
    if not header_value:
        return []
    return [m.group(2).lower() for m in _EMAIL_ADDR_RE.finditer(header_value)]


def extract_email_address(header_value: str) -> Optional[str]:
    """Extract email address from header (e.g., 'Name <email@domain.com>' -> 'email@domain.com')."""
    if not header_value:
        return None
    
    # Try to find email in angle brackets
    match = re.search(r'<([^>]+@[^>]+)>', header_value)
    if match:
        return match.group(1).lower().strip()
    
    # Try to find email without brackets
    match = _EMAIL_ADDR_RE.search(header_value)
    if match:
        return f"{match.group(1).lower()}@{match.group(2).lower()}"
    
    return None


def extract_first_domain_from_header(header_value: str) -> Optional[str]:
    domains = extract_domains_from_header(header_value)
    return domains[0] if domains else None


def extract_display_name(header_value: str) -> Optional[str]:
    """Extract display name from From header (e.g., 'PayPal Support' from 'PayPal Support <support@paypal.com>')."""
    if not header_value:
        return None
    # Match: "Display Name" <email@domain.com> or Display Name <email@domain.com>
    match = re.search(r'^"?([^"<>]+)"?\s*<', header_value)
    if match:
        name = match.group(1).strip()
        return name if name else None
    return None


