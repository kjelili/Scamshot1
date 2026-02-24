"""
Email Format Conversion Module.

Supports converting various email formats to RFC822 (.eml) format:
- .eml (RFC822/MIME standard) - native support
- .txt (raw email text) - native support
- .msg (Microsoft Outlook) - requires extract-msg package
- .mbox (Unix mailbox format) - multiple emails in one file
- .emlx (Apple Mail format) - macOS email format
"""
from __future__ import annotations

import io
import logging
from typing import Optional, Tuple

logger = logging.getLogger(__name__)

# Try to import extract-msg, but gracefully handle if not available
try:
    import extract_msg
    EXTRACT_MSG_AVAILABLE = True
except ImportError:
    EXTRACT_MSG_AVAILABLE = False
    logger.warning("extract-msg not installed. .msg file support disabled.")


def is_msg_supported() -> bool:
    """Check if .msg file support is available."""
    return EXTRACT_MSG_AVAILABLE


def msg_to_eml(msg_bytes: bytes) -> Optional[bytes]:
    """
    Convert Microsoft Outlook .msg file to RFC822 .eml format.
    
    Args:
        msg_bytes: Raw bytes of the .msg file
        
    Returns:
        RFC822 formatted email as bytes, or None if conversion fails
    """
    if not EXTRACT_MSG_AVAILABLE:
        logger.error("extract-msg library not installed")
        return None
    
    try:
        # Parse .msg file from bytes
        msg_file = io.BytesIO(msg_bytes)
        msg = extract_msg.Message(msg_file)
        
        # Build RFC822 headers
        headers = []
        
        # From header
        sender = msg.sender or ""
        sender_email = getattr(msg, 'senderEmail', '') or ""
        if sender and sender_email:
            headers.append(f"From: {sender} <{sender_email}>")
        elif sender_email:
            headers.append(f"From: {sender_email}")
        elif sender:
            headers.append(f"From: {sender}")
        
        # To header
        to_addr = msg.to or ""
        if to_addr:
            headers.append(f"To: {to_addr}")
        
        # CC header
        cc_addr = msg.cc or ""
        if cc_addr:
            headers.append(f"Cc: {cc_addr}")
        
        # Subject
        subject = msg.subject or ""
        headers.append(f"Subject: {subject}")
        
        # Date
        date = msg.date or ""
        if date:
            headers.append(f"Date: {date}")
        
        # Message-ID (if available)
        message_id = getattr(msg, 'messageId', None) or getattr(msg, 'message_id', None)
        if message_id:
            headers.append(f"Message-ID: {message_id}")
        
        # Reply-To (if available)
        reply_to = getattr(msg, 'replyTo', None) or getattr(msg, 'reply_to', None)
        if reply_to:
            headers.append(f"Reply-To: {reply_to}")
        
        # MIME headers
        headers.append("MIME-Version: 1.0")
        
        # Get body content
        body_text = msg.body or ""
        html_body = getattr(msg, 'htmlBody', None) or getattr(msg, 'html_body', None)
        
        # Build email content
        if html_body and body_text:
            # Multipart email with both text and HTML
            boundary = "----=_Part_ScamShot_Boundary"
            headers.append(f'Content-Type: multipart/alternative; boundary="{boundary}"')
            
            body_parts = []
            body_parts.append(f"--{boundary}")
            body_parts.append("Content-Type: text/plain; charset=utf-8")
            body_parts.append("")
            body_parts.append(body_text)
            body_parts.append(f"--{boundary}")
            body_parts.append("Content-Type: text/html; charset=utf-8")
            body_parts.append("")
            body_parts.append(html_body)
            body_parts.append(f"--{boundary}--")
            
            body = "\r\n".join(body_parts)
        elif html_body:
            headers.append("Content-Type: text/html; charset=utf-8")
            body = html_body
        else:
            headers.append("Content-Type: text/plain; charset=utf-8")
            body = body_text
        
        # Combine headers and body
        eml_content = "\r\n".join(headers) + "\r\n\r\n" + body
        
        # Clean up
        msg.close()
        
        return eml_content.encode('utf-8', errors='replace')
        
    except Exception as e:
        logger.error(f"Failed to convert .msg to .eml: {e}")
        return None


def mbox_to_eml(mbox_bytes: bytes) -> Optional[bytes]:
    """
    Extract first email from .mbox format and convert to RFC822.
    
    .mbox files contain multiple emails separated by "From " lines.
    This function extracts the first email message.
    
    Args:
        mbox_bytes: Raw bytes of the .mbox file
        
    Returns:
        RFC822 formatted email as bytes, or None if conversion fails
    """
    try:
        text = mbox_bytes.decode('utf-8', errors='replace')
        
        # Split by "From " lines (mbox separator)
        # Look for lines starting with "From " followed by email address
        from_pattern = r'^From \S+@\S+.*\d{4}$'
        
        # Find all "From " separators
        lines = text.split('\n')
        message_starts = []
        for i, line in enumerate(lines):
            if re.match(from_pattern, line) or (line.startswith('From ') and i == 0):
                message_starts.append(i)
        
        # Extract first message (or entire file if no separators found)
        if len(message_starts) > 1:
            # Multiple messages - extract first one
            first_message = '\n'.join(lines[message_starts[0]:message_starts[1]])
        else:
            # Single message or no separators - use entire content
            first_message = text
        
        # Remove the "From " separator line if present
        if first_message.startswith('From '):
            first_message = '\n'.join(first_message.split('\n')[1:])
        
        # Unescape ">From " back to "From " (mboxrd format)
        first_message = first_message.replace('>From ', 'From ')
        
        return first_message.encode('utf-8', errors='replace')
        
    except Exception as e:
        logger.error(f"Failed to convert .mbox to .eml: {e}")
        return None


def emlx_to_eml(emlx_bytes: bytes) -> Optional[bytes]:
    """
    Convert Apple Mail .emlx file to RFC822 .eml format.
    
    .emlx files are plist XML with email data, or can be plain RFC822.
    
    Args:
        emlx_bytes: Raw bytes of the .emlx file
        
    Returns:
        RFC822 formatted email as bytes, or None if conversion fails
    """
    try:
        text = emlx_bytes.decode('utf-8', errors='replace')
        
        # Check if it's plist XML format
        if text.strip().startswith('<?xml') or text.strip().startswith('<plist'):
            # Try to parse as plist and extract email data
            try:
                # .emlx files can be binary plist or XML plist
                if text.strip().startswith('<?xml'):
                    # XML plist
                    plist_data = plistlib.loads(emlx_bytes)
                else:
                    # Binary plist - plistlib.loads handles both XML and binary
                    plist_data = plistlib.loads(emlx_bytes)
                
                # Extract email data from plist
                # Apple Mail stores email in various keys
                email_data = plist_data.get('MessageData', {})
                if isinstance(email_data, dict):
                    # Try to find email content
                    email_text = email_data.get('email', '') or email_data.get('message', '')
                    if email_text:
                        return email_text.encode('utf-8', errors='replace')
                
                # If plist parsing doesn't work, try to find RFC822 content
                # Sometimes the email is embedded in the plist
                if 'From:' in text or 'Subject:' in text:
                    # Extract RFC822 portion
                    # Look for email headers
                    lines = text.split('\n')
                    email_start = None
                    for i, line in enumerate(lines):
                        if line.startswith('From:') or line.startswith('Subject:'):
                            email_start = i
                            break
                    
                    if email_start:
                        email_content = '\n'.join(lines[email_start:])
                        return email_content.encode('utf-8', errors='replace')
                
            except Exception as plist_error:
                logger.debug(f"Plist parsing failed, trying as plain RFC822: {plist_error}")
                # Fall through to RFC822 check
        
        # Check if it's already RFC822 format (some .emlx files are just RFC822)
        rfc822_indicators = ['From:', 'To:', 'Subject:', 'Date:']
        if any(indicator in text for indicator in rfc822_indicators):
            return emlx_bytes  # Already in RFC822 format
        
        return None
        
    except Exception as e:
        logger.error(f"Failed to convert .emlx to .eml: {e}")
        return None


def validate_email_content(content: bytes) -> Tuple[bool, str]:
    """
    Validate that content appears to be a valid email format.
    
    Args:
        content: Raw bytes of the file
        
    Returns:
        Tuple of (is_valid, format_detected)
        format_detected can be: "rfc822", "msg", "mbox", "emlx", "unknown"
    """
    # Check for .msg file (OLE2 compound document)
    # Magic bytes: D0 CF 11 E0 A1 B1 1A E1
    if content[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
        return True, "msg"
    
    # Check for .emlx (Apple Mail) - plist XML
    try:
        text = content.decode('utf-8', errors='replace')[:500]
        if text.strip().startswith('<?xml') or text.strip().startswith('<plist'):
            # Check if it contains email indicators
            if 'From:' in text or 'Subject:' in text or 'MessageData' in text:
                return True, "emlx"
    except Exception:
        pass
    
    # Check for .mbox format (Unix mailbox)
    try:
        text = content.decode('utf-8', errors='replace')[:2000]
        # .mbox files start with "From " followed by email address and date
        import re
        from_pattern = r'^From \S+@\S+.*\d{4}$'
        lines = text.split('\n')[:10]  # Check first 10 lines
        if any(re.match(from_pattern, line) for line in lines):
            # Also check for email headers after the From line
            if any('From:' in line or 'Subject:' in line or 'To:' in line for line in lines):
                return True, "mbox"
    except Exception:
        pass
    
    # Check for RFC822 format (text-based email)
    try:
        text = content.decode('utf-8', errors='replace')[:2000]
        
        # Common RFC822 headers
        rfc822_indicators = [
            'From:', 'To:', 'Subject:', 'Date:',
            'MIME-Version:', 'Content-Type:', 'Message-ID:',
            'Received:', 'Return-Path:'
        ]
        
        # Count how many indicators are present
        matches = sum(1 for indicator in rfc822_indicators if indicator in text)
        
        if matches >= 2:  # At least 2 headers found
            return True, "rfc822"
            
    except Exception:
        pass
    
    return False, "unknown"


def convert_to_eml(content: bytes, filename: str = "") -> Tuple[Optional[bytes], str]:
    """
    Convert email content to RFC822 format based on file type.
    
    Args:
        content: Raw file bytes
        filename: Original filename (used to determine format)
        
    Returns:
        Tuple of (eml_bytes, error_message)
        If successful, error_message is empty
    """
    filename_lower = filename.lower() if filename else ""
    
    # Validate content
    is_valid, detected_format = validate_email_content(content)
    
    # Handle .msg files
    if filename_lower.endswith('.msg') or detected_format == "msg":
        if not EXTRACT_MSG_AVAILABLE:
            return None, "Microsoft Outlook .msg support not available. Install extract-msg package."
        
        eml_bytes = msg_to_eml(content)
        if eml_bytes:
            return eml_bytes, ""
        else:
            return None, "Failed to parse .msg file. The file may be corrupted or in an unsupported format."
    
    # Handle .mbox files (Unix mailbox format)
    if filename_lower.endswith('.mbox') or filename_lower.endswith('.mboxrd') or filename_lower.endswith('.mboxcl') or detected_format == "mbox":
        eml_bytes = mbox_to_eml(content)
        if eml_bytes:
            return eml_bytes, ""
        else:
            return None, "Failed to parse .mbox file. The file may be corrupted or in an unsupported format."
    
    # Handle .emlx files (Apple Mail format)
    if filename_lower.endswith('.emlx') or detected_format == "emlx":
        eml_bytes = emlx_to_eml(content)
        if eml_bytes:
            return eml_bytes, ""
        else:
            return None, "Failed to parse .emlx file. The file may be corrupted or in an unsupported format."
    
    # Handle .eml and .txt files (RFC822 format)
    if filename_lower.endswith('.eml') or filename_lower.endswith('.txt') or detected_format == "rfc822":
        # Already in correct format, just return as-is
        return content, ""
    
    # Unknown format - try to detect
    if is_valid:
        if detected_format == "rfc822":
            return content, ""
        elif detected_format == "msg":
            if EXTRACT_MSG_AVAILABLE:
                eml_bytes = msg_to_eml(content)
                if eml_bytes:
                    return eml_bytes, ""
            return None, "Detected .msg format but conversion failed."
        elif detected_format == "mbox":
            eml_bytes = mbox_to_eml(content)
            if eml_bytes:
                return eml_bytes, ""
            return None, "Detected .mbox format but conversion failed."
        elif detected_format == "emlx":
            eml_bytes = emlx_to_eml(content)
            if eml_bytes:
                return eml_bytes, ""
            return None, "Detected .emlx format but conversion failed."
    
    return None, f"Unsupported or unrecognized email format. Supported formats: .eml, .txt, .msg, .mbox, .emlx"

