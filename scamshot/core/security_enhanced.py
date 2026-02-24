"""
Enhanced Security Module

Additional security checks and validations to prevent security breaches.
Keeps the app simple while ensuring robust security.
"""
from __future__ import annotations

import re
import hashlib
from typing import Optional, List
from pathlib import Path
import logging

logger = logging.getLogger(__name__)


# Dangerous file extensions
DANGEROUS_EXTENSIONS = {
    '.exe', '.bat', '.cmd', '.com', '.pif', '.scr', '.vbs', '.js', '.jar',
    '.app', '.deb', '.pkg', '.dmg', '.msi', '.sh', '.ps1', '.py', '.rb',
    '.pl', '.php', '.asp', '.aspx', '.jsp', '.html', '.htm'
}

# Maximum file sizes (in bytes)
MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB
MAX_EMAIL_SIZE = 10 * 1024 * 1024  # 10 MB

# Suspicious patterns (only truly dangerous patterns)
SUSPICIOUS_PATTERNS = [
    r'\.\./',  # Path traversal
    r'\.\.\\',  # Windows path traversal
    r'%2e%2e%2f',  # URL encoded path traversal
    r'<script[^>]*>',  # Script tags (more specific)
    r'javascript:\s*[^"\'<>\s]',  # JavaScript protocol with code
    r'data:\s*text/html',  # Data URI with HTML
    r'vbscript:',  # VBScript protocol
    r'<iframe[^>]*src',  # Suspicious iframe
]


def validate_file_upload(filename: str, content: bytes) -> tuple[bool, Optional[str]]:
    """
    Validate file upload for security.
    
    Args:
        filename: Name of the file
        content: File content
        
    Returns:
        (is_valid, error_message)
    """
    # Check file size
    if len(content) > MAX_FILE_SIZE:
        return False, f"File size exceeds maximum allowed size ({MAX_FILE_SIZE / 1024 / 1024} MB)"
    
    # Check file extension
    file_ext = Path(filename).suffix.lower()
    if file_ext in DANGEROUS_EXTENSIONS:
        return False, f"Dangerous file extension not allowed: {file_ext}"
    
    # Check filename for path traversal patterns only
    path_traversal_patterns = [r'\.\./', r'\.\.\\', r'%2e%2e%2f']
    for pattern in path_traversal_patterns:
        if re.search(pattern, filename, re.IGNORECASE):
            return False, f"Suspicious pattern detected in filename: {pattern}"
    
    # Check content for truly dangerous patterns (first 1KB)
    try:
        content_preview = content[:1024].decode('utf-8', errors='ignore')
        # Only check for script tags and javascript: in file content
        dangerous_patterns = [r'<script[^>]*>', r'javascript:\s*[^"\'<>\s]']
        for pattern in dangerous_patterns:
            if re.search(pattern, content_preview, re.IGNORECASE):
                return False, f"Dangerous pattern detected in file content: {pattern}"
    except:
        pass  # If we can't decode, skip content check
    
    return True, None


def validate_email_content(content: str) -> tuple[bool, Optional[str]]:
    """
    Enhanced email content validation.
    Smart validation that flags only truly dangerous patterns.
    
    Args:
        content: Email content to validate
        
    Returns:
        (is_valid, error_message)
    """
    # Check size
    if len(content) > MAX_EMAIL_SIZE:
        return False, f"Email size exceeds maximum allowed size ({MAX_EMAIL_SIZE / 1024 / 1024} MB)"
    
    # Check for suspicious patterns (only truly dangerous ones)
    for pattern in SUSPICIOUS_PATTERNS:
        matches = re.finditer(pattern, content, re.IGNORECASE)
        for match in matches:
            # Get context around the match
            start = max(0, match.start() - 20)
            end = min(len(content), match.end() + 20)
            context = content[start:end]
            
            # Skip if it's in a comment or quoted string (likely safe)
            if '<!--' in content[max(0, start-10):start] or '-->' in content[end:min(len(content), end+10)]:
                continue
            
            # Only flag if it's in a dangerous context
            # Script tags and javascript: are always dangerous
            if 'script' in pattern.lower() or 'javascript:' in pattern.lower():
                return False, f"Suspicious pattern detected: {pattern} (context: ...{context}...)"
    
    # Check for potential parser bombs (excessive nesting)
    if content.count('<') > 10000 or content.count('>') > 10000:
        return False, "Email contains excessive HTML tags (potential parser bomb)"
    
    # Check for excessive event handlers (might indicate XSS attempt)
    # But allow a reasonable number (legitimate emails, especially from Outlook or marketing tools, can have many)
    # Only flag if there are an extremely high number AND they contain suspicious code patterns
    event_handler_count = len(re.findall(r'on\w+\s*=', content, re.IGNORECASE))
    
    # Very high threshold (500) - legitimate emails can have many event handlers
    # Only block if there are an extreme number (1000+) which is almost certainly malicious
    if event_handler_count > 1000:
        # Check if event handlers contain suspicious code patterns
        suspicious_patterns_in_handlers = [
            r'on\w+\s*=\s*["\']?\s*javascript:',
            r'on\w+\s*=\s*["\']?\s*eval\s*\(',
            r'on\w+\s*=\s*["\']?\s*alert\s*\(',
            r'on\w+\s*=\s*["\']?\s*<script',
        ]
        
        has_suspicious_code = False
        for pattern in suspicious_patterns_in_handlers:
            if re.search(pattern, content, re.IGNORECASE):
                has_suspicious_code = True
                break
        
        # Only block if both conditions are met: extreme count AND suspicious code
        if has_suspicious_code:
            return False, f"Email contains excessive event handlers ({event_handler_count}) with suspicious code patterns, possible XSS attempt"
    
    # For counts between 500-1000, log a warning but don't block (legitimate marketing emails)
    if event_handler_count > 500:
        logger.debug(f"Email contains many event handlers ({event_handler_count}), but allowing (may be legitimate marketing email)")
    
    return True, None


def sanitize_filename(filename: str) -> str:
    """
    Sanitize filename to prevent path traversal and other issues.
    
    Args:
        filename: Original filename
        
    Returns:
        Sanitized filename
    """
    # Remove path components
    filename = Path(filename).name
    
    # Remove dangerous characters
    filename = re.sub(r'[<>:"/\\|?*]', '_', filename)
    
    # Limit length
    if len(filename) > 255:
        name, ext = Path(filename).stem, Path(filename).suffix
        filename = name[:255 - len(ext)] + ext
    
    return filename


def hash_content(content: bytes) -> str:
    """
    Generate secure hash of content.
    
    Args:
        content: Content to hash
        
    Returns:
        SHA256 hash
    """
    return hashlib.sha256(content).hexdigest()


def check_rate_limit_abuse(ip_address: str, request_count: int, time_window: int = 60) -> bool:
    """
    Check for potential rate limit abuse.
    
    Args:
        ip_address: Client IP address
        request_count: Number of requests in time window
        time_window: Time window in seconds
        
    Returns:
        True if abuse detected
    """
    # Simple heuristic: more than 100 requests per minute is suspicious
    if request_count > 100:
        logger.warning(f"Potential rate limit abuse from {ip_address}: {request_count} requests in {time_window}s")
        return True
    return False
