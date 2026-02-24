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

