from __future__ import annotations

import hashlib
import hmac
import logging
import re
from functools import wraps
from typing import Optional

from fastapi import HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader

from scamshot.core.config import get_settings

logger = logging.getLogger(__name__)

# API Key security
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

# Input validation
MAX_EMAIL_SIZE = 50 * 1024 * 1024  # 50MB default (will be overridden by config)
EMAIL_SIZE_PATTERN = re.compile(r".{0,10485760}", re.DOTALL)  # 10MB default


def validate_email_size(content: bytes | str, max_size: int) -> None:
    """Validate email content size."""
    size = len(content) if isinstance(content, bytes) else len(content.encode("utf-8"))
    if size > max_size:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Email too large. Maximum size: {max_size / (1024 * 1024):.1f}MB",
        )


def sanitize_input(text: str, max_length: int = 1000000) -> str:
    """Sanitize user input to prevent injection attacks."""
    if len(text) > max_length:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Input too long. Maximum length: {max_length}",
        )
    # Remove null bytes and control characters (except newlines and tabs)
    sanitized = re.sub(r"[\x00-\x08\x0b-\x0c\x0e-\x1f]", "", text)
    return sanitized


def validate_api_key(api_key: Optional[str] = None) -> bool:
    """Validate API key if required."""
    settings = get_settings()
    
    if not settings.api_key_required:
        return True
    
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API key required. Provide X-API-Key header.",
        )
    
    # Check against configured API keys
    valid_keys = settings.api_keys_list
    if api_key not in valid_keys:
        logger.warning(f"Invalid API key attempt")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key",
        )
    
    return True


def require_api_key(func):
    """Decorator to require API key for endpoint."""
    @wraps(func)
    async def wrapper(*args, request: Request = None, **kwargs):
        # Extract API key from header
        if request:
            api_key = request.headers.get("X-API-Key")
            validate_api_key(api_key)
        return await func(*args, request=request, **kwargs)
    return wrapper


async def secure_headers_middleware(request: Request, call_next):
    """Add security headers to responses."""
    response = await call_next(request)
    
    # Security headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    
    return response


def sanitize_filename(filename: str) -> str:
    """
    Sanitize filename to prevent path traversal and other attacks.
    
    Args:
        filename: Original filename
        
    Returns:
        Sanitized filename safe for use
    """
    if not filename:
        return "unnamed_file"
    
    # Remove path components (path traversal protection)
    filename = filename.replace("\\", "/")  # Normalize separators
    filename = filename.split("/")[-1]  # Get basename only
    filename = filename.split("\\")[-1]  # Handle Windows paths
    
    # Remove dangerous characters
    dangerous_chars = ['<', '>', ':', '"', '|', '?', '*', '\x00']
    for char in dangerous_chars:
        filename = filename.replace(char, '_')
    
    # Remove leading/trailing dots and spaces (Windows issue)
    filename = filename.strip('. ')
    
    # Limit length
    if len(filename) > 255:
        name, ext = filename.rsplit('.', 1) if '.' in filename else (filename, '')
        filename = name[:250] + ('.' + ext if ext else '')
    
    # Remove RTL override characters (Unicode attack)
    rtl_chars = ['\u202e', '\u200e', '\u200f', '\u202a', '\u202b', '\u202c', '\u202d']
    for char in rtl_chars:
        filename = filename.replace(char, '')
    
    # If filename becomes empty or only dots, use default
    if not filename or filename == '.' or filename == '..':
        return "unnamed_file"
    
    return filename


def validate_file_extension(filename: str, allowed_extensions: list[str]) -> tuple[bool, str]:
    """
    Validate file extension properly (prevents double extension attacks).
    
    Args:
        filename: Filename to validate
        allowed_extensions: List of allowed extensions (e.g., ['.eml', '.txt'])
        
    Returns:
        Tuple of (is_valid, detected_extension)
    """
    if not filename:
        return False, ""
    
    # Sanitize filename first
    filename = sanitize_filename(filename)
    
    # Get proper extension (last one after final dot)
    if '.' not in filename:
        return False, ""
    
    # Split properly to get real extension
    parts = filename.rsplit('.', 1)
    if len(parts) != 2:
        return False, ""
    
    extension = '.' + parts[1].lower()
    
    # Check for double extension (e.g., file.pdf.exe)
    name_part = parts[0]
    if '.' in name_part:
        # Has multiple dots - check if any part matches dangerous extensions
        name_extensions = ['.' + part.lower() for part in name_part.split('.') if part]
        dangerous_exts = ['.exe', '.bat', '.cmd', '.com', '.scr', '.vbs', '.js', '.jar', '.ps1']
        if any(ext in dangerous_exts for ext in name_extensions):
            return False, extension  # Reject - has dangerous extension in name
    
    # Check if extension is in allowed list
    if extension in [ext.lower() for ext in allowed_extensions]:
        return True, extension
    
    return False, extension


def validate_file_signature(content: bytes, expected_extension: str) -> tuple[bool, str]:
    """
    Validate file signature (magic bytes) matches expected format.
    
    Args:
        content: File content bytes
        expected_extension: Expected file extension (e.g., '.eml')
        
    Returns:
        Tuple of (is_valid, detected_type)
    """
    if len(content) < 8:
        return False, "file_too_small"
    
    expected_extension = expected_extension.lower()
    
    # Check for executable signatures (reject these)
    executable_signatures = {
        b'MZ': 'windows_executable',  # Windows PE
        b'\x7fELF': 'linux_executable',  # Linux ELF
        b'PK\x03\x04': 'zip_archive',  # ZIP (could be JAR, APK, etc.)
        b'Rar!\x1a\x07': 'rar_archive',
        b'7z\xbc\xaf\x27\x1c': '7z_archive',
        b'\x1f\x8b': 'gzip_archive',
        b'%PDF': 'pdf_file',  # PDF (not executable but not email)
    }
    
    # Check for dangerous signatures
    for sig, file_type in executable_signatures.items():
        if content.startswith(sig):
            if file_type in ['windows_executable', 'linux_executable']:
                return False, f"executable_{file_type}"
            # Allow archives only if we're expecting them (we don't for email)
            if file_type.endswith('_archive'):
                return False, f"archive_{file_type}"
    
    # Validate expected format
    if expected_extension == '.msg':
        # .msg files are OLE2 compound documents
        # Magic bytes: D0 CF 11 E0 A1 B1 1A E1
        if content[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
            return True, 'msg'
        return False, 'invalid_msg_format'
    
    elif expected_extension in ['.mbox', '.mboxrd', '.mboxcl']:
        # .mbox files are text-based mailbox format
        try:
            text = content[:2000].decode('utf-8', errors='replace')
            # Check for "From " separator line
            import re
            from_pattern = r'^From \S+@\S+.*\d{4}$'
            lines = text.split('\n')[:10]
            if any(re.match(from_pattern, line) for line in lines):
                # Check for email headers
                if any('From:' in line or 'Subject:' in line for line in lines):
                    return True, 'mbox'
        except Exception:
            pass
        return False, 'invalid_mbox_format'
    
    elif expected_extension == '.emlx':
        # .emlx files can be plist XML or RFC822
        try:
            text = content[:500].decode('utf-8', errors='replace')
            if text.strip().startswith('<?xml') or text.strip().startswith('<plist'):
                # Plist format
                if 'MessageData' in text or 'From:' in text:
                    return True, 'emlx'
            elif 'From:' in text or 'Subject:' in text:
                # RFC822 format
                return True, 'emlx'
        except Exception:
            pass
        return False, 'invalid_emlx_format'
    
    elif expected_extension in ['.eml', '.txt']:
        # RFC822 format - should be text-based
        try:
            # Check if it's valid text (UTF-8, ASCII, or common encodings)
            text_sample = content[:1024].decode('utf-8', errors='replace')
            
            # Check for RFC822 email headers
            rfc822_indicators = [
                'From:', 'To:', 'Subject:', 'Date:',
                'MIME-Version:', 'Content-Type:', 'Message-ID:',
                'Received:', 'Return-Path:'
            ]
            
            matches = sum(1 for indicator in rfc822_indicators if indicator in text_sample)
            
            if matches >= 2:  # At least 2 email headers found
                return True, 'rfc822'
            
            # For .txt, just check if it's valid text
            if expected_extension == '.txt':
                # Check if mostly printable characters
                printable_ratio = sum(1 for c in text_sample if c.isprintable() or c in '\n\r\t') / len(text_sample) if text_sample else 0
                if printable_ratio > 0.8:
                    return True, 'text'
            
        except Exception:
            pass
        
        return False, 'invalid_text_format'
    
    return False, 'unknown_format'


def validate_upload_file(
    filename: str,
    content: bytes,
    allowed_extensions: list[str],
    max_size: int
) -> tuple[bool, str]:
    """
    Comprehensive file upload validation.
    
    Args:
        filename: Original filename
        content: File content bytes
        allowed_extensions: List of allowed extensions
        max_size: Maximum file size in bytes
        
    Returns:
        Tuple of (is_valid, error_message)
    """
    # 1. Validate file size
    if len(content) > max_size:
        return False, f"File too large. Maximum size: {max_size / (1024 * 1024):.1f}MB"
    
    if len(content) == 0:
        return False, "File is empty"
    
    # 2. Sanitize and validate filename
    sanitized_filename = sanitize_filename(filename)
    if sanitized_filename != filename:
        # Filename was modified - log warning but allow if still valid
        logger.warning(f"Filename sanitized: {filename} -> {sanitized_filename}")
    
    # 3. Validate extension (prevents double extension attacks)
    is_valid_ext, detected_ext = validate_file_extension(sanitized_filename, allowed_extensions)
    if not is_valid_ext:
        return False, f"Invalid file extension. Allowed: {', '.join(allowed_extensions)}"
    
    # 4. Validate file signature (magic bytes)
    is_valid_sig, sig_type = validate_file_signature(content, detected_ext)
    if not is_valid_sig:
        if 'executable' in sig_type:
            return False, "File appears to be an executable. Only email files are allowed."
        if 'archive' in sig_type:
            return False, "File appears to be an archive. Only email files are allowed."
        return False, f"File signature does not match expected format for {detected_ext} files."
    
    # 5. Additional security checks
    # Check for suspicious patterns in content
    if len(content) > 100:
        # Check for embedded scripts in first 1KB
        sample = content[:1024].lower()
        dangerous_patterns = [
            b'<script',
            b'javascript:',
            b'vbscript:',
            b'onerror=',
            b'onload=',
            b'eval(',
            b'exec(',
        ]
        for pattern in dangerous_patterns:
            if pattern in sample:
                logger.warning(f"Suspicious pattern detected in file: {pattern}")
                # Don't reject, but log - email might legitimately contain these in body
    
    return True, ""


def validate_email_content(content: bytes | str) -> None:
    """Validate email content for security issues."""
    settings = get_settings()
    max_size = int(settings.max_email_size_mb * 1024 * 1024)
    
    validate_email_size(content, max_size)
    
    if isinstance(content, str):
        sanitize_input(content)


def hash_api_key(api_key: str) -> str:
    """Hash API key for secure storage (one-way)."""
    return hashlib.sha256(api_key.encode()).hexdigest()


def verify_api_key_hash(api_key: str, hashed: str) -> bool:
    """Verify API key against hash."""
    return hmac.compare_digest(hash_api_key(api_key), hashed)

