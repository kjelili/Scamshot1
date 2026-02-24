"""Attachment analysis for detecting malicious files."""
from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


@dataclass
class AttachmentInfo:
    """Information about a single attachment."""
    filename: str
    content_type: str
    size_bytes: int
    md5_hash: Optional[str] = None
    sha256_hash: Optional[str] = None
    
    # Risk indicators
    is_executable: bool = False
    is_archive: bool = False
    is_script: bool = False
    is_document_with_macros: bool = False
    has_double_extension: bool = False
    is_suspicious: bool = False
    
    flags: List[str] = field(default_factory=list)
    risk_score: int = 0


@dataclass
class AttachmentAnalysisResult:
    """Result from attachment analysis."""
    total_attachments: int = 0
    attachments: List[AttachmentInfo] = field(default_factory=list)
    suspicious_count: int = 0
    executable_count: int = 0
    archive_count: int = 0
    flags: List[str] = field(default_factory=list)
    risk_score_contribution: int = 0


# Dangerous file extensions
_EXECUTABLE_EXTENSIONS = {
    'exe', 'com', 'bat', 'cmd', 'msi', 'scr', 'pif', 'application',
    'gadget', 'hta', 'cpl', 'msc', 'jar', 'vb', 'vbs', 'vbe',
    'js', 'jse', 'ws', 'wsf', 'wsc', 'wsh', 'ps1', 'ps1xml',
    'ps2', 'ps2xml', 'psc1', 'psc2', 'msh', 'msh1', 'msh2',
    'mshxml', 'msh1xml', 'msh2xml', 'scf', 'lnk', 'inf', 'reg'
}

_SCRIPT_EXTENSIONS = {
    'js', 'jse', 'vbs', 'vbe', 'wsf', 'wsh', 'ps1', 'py', 'pl',
    'sh', 'bash', 'php', 'asp', 'aspx', 'rb', 'lua'
}

_ARCHIVE_EXTENSIONS = {
    'zip', 'rar', '7z', 'tar', 'gz', 'tgz', 'bz2', 'xz',
    'cab', 'arj', 'lzh', 'ace', 'iso', 'img'
}

_DOCUMENT_MACRO_EXTENSIONS = {
    'doc', 'docm', 'dotm', 'xls', 'xlsm', 'xltm', 'xlam',
    'ppt', 'pptm', 'potm', 'ppam', 'sldm', 'docb'
}

# File signatures (magic bytes) for executables
_EXECUTABLE_SIGNATURES = {
    b'MZ': 'windows_executable',  # Windows PE
    b'\x7fELF': 'linux_executable',  # Linux ELF
    b'PK': 'zip_archive',  # Could be JAR, APK, etc.
    b'Rar!': 'rar_archive',
    b'7z\xbc\xaf': '7z_archive',
    b'\x1f\x8b': 'gzip_archive',
}

# Suspicious filename patterns
_SUSPICIOUS_FILENAME_PATTERNS = [
    r'invoice.*\.(exe|zip|js)',
    r'payment.*\.(exe|zip|js)',
    r'document.*\.(exe|zip|js|html)',
    r'order.*\.(exe|zip|js)',
    r'receipt.*\.(exe|zip|js)',
    r'urgent.*\.(exe|zip|js)',
    r'\.pdf\.exe$',
    r'\.doc\.exe$',
    r'\.jpg\.exe$',
    r'\.png\.exe$',
]


def _get_file_extension(filename: str) -> str:
    """Get lowercase file extension."""
    if '.' not in filename:
        return ''
    return filename.rsplit('.', 1)[-1].lower()


def _has_double_extension(filename: str) -> bool:
    """Check for double extension (e.g., file.pdf.exe)."""
    parts = filename.lower().split('.')
    if len(parts) < 3:
        return False
    
    # Check if last two parts are both known extensions
    last_ext = parts[-1]
    second_ext = parts[-2]
    
    dangerous = _EXECUTABLE_EXTENSIONS | _SCRIPT_EXTENSIONS | _ARCHIVE_EXTENSIONS
    document_exts = {'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'rtf'}
    image_exts = {'jpg', 'jpeg', 'png', 'gif', 'bmp', 'tiff'}
    
    # Dangerous: document/image extension followed by executable
    if second_ext in (document_exts | image_exts) and last_ext in dangerous:
        return True
    
    return False


def _check_file_signature(data: bytes) -> Optional[str]:
    """Check file signature (magic bytes)."""
    if len(data) < 4:
        return None
    
    for signature, file_type in _EXECUTABLE_SIGNATURES.items():
        if data.startswith(signature):
            return file_type
    
    return None


def _is_suspicious_filename(filename: str) -> Tuple[bool, List[str]]:
    """Check if filename matches suspicious patterns."""
    filename_lower = filename.lower()
    flags = []
    
    for pattern in _SUSPICIOUS_FILENAME_PATTERNS:
        if re.search(pattern, filename_lower, re.I):
            flags.append(f"suspicious_filename_pattern")
            return True, flags
    
    # Check for hidden/system file indicators
    if filename.startswith('.'):
        flags.append("hidden_file")
    
    if filename.lower() in ['desktop.ini', 'thumbs.db', 'autorun.inf']:
        flags.append("system_file_name")
        return True, flags
    
    # Very long filenames
    if len(filename) > 100:
        flags.append("very_long_filename")
    
    # Excessive spaces or special characters
    if '   ' in filename or filename.count(' ') > 5:
        flags.append("excessive_spaces_in_filename")
    
    # Unicode tricks
    if any(ord(c) > 127 for c in filename):
        # Check for RTL override
        if '\u202e' in filename or '\u200e' in filename or '\u200f' in filename:
            flags.append("unicode_rtl_override")
            return True, flags
    
    return bool(flags), flags


def analyze_attachment(
    filename: str,
    content_type: str,
    data: bytes
) -> AttachmentInfo:
    """Analyze a single attachment.
    
    Enhanced with advanced file type spoofing detection.
    
    Args:
        filename: Original filename
        content_type: MIME content type
        data: Raw attachment data
        
    Returns:
        AttachmentInfo with analysis results
    """
    info = AttachmentInfo(
        filename=filename,
        content_type=content_type,
        size_bytes=len(data),
    )
    
    # Calculate hashes
    info.md5_hash = hashlib.md5(data).hexdigest()
    info.sha256_hash = hashlib.sha256(data).hexdigest()
    
    # Enhanced: Advanced file type spoofing detection
    try:
        from scamshot.core.signals.advanced_detection import detect_file_type_spoofing
        
        file_spoofing_flags = detect_file_type_spoofing(filename, data)
        if file_spoofing_flags:
            info.flags.extend(file_spoofing_flags)
            info.is_suspicious = True
            info.risk_score += 35  # High risk for file type spoofing
            logger.warning(f"File type spoofing detected for {filename}: {file_spoofing_flags}")
    except Exception as e:
        logger.debug(f"Advanced file type spoofing detection failed: {e}")
    
    # Get extension
    ext = _get_file_extension(filename)
    
    # Check extension type
    if ext in _EXECUTABLE_EXTENSIONS:
        info.is_executable = True
        info.is_suspicious = True
        info.flags.append("executable_extension")
    
    if ext in _SCRIPT_EXTENSIONS:
        info.is_script = True
        info.is_suspicious = True
        info.flags.append("script_extension")
    
    if ext in _ARCHIVE_EXTENSIONS:
        info.is_archive = True
        info.flags.append("archive_file")
    
    if ext in _DOCUMENT_MACRO_EXTENSIONS:
        info.is_document_with_macros = True
        info.flags.append("macro_enabled_document")
    
    # Check for double extension
    if _has_double_extension(filename):
        info.has_double_extension = True
        info.is_suspicious = True
        info.flags.append("double_extension")
    
    # Check filename patterns
    suspicious, pattern_flags = _is_suspicious_filename(filename)
    if suspicious:
        info.is_suspicious = True
        info.flags.extend(pattern_flags)
    
    # Check file signature
    if len(data) >= 4:
        file_type = _check_file_signature(data)
        if file_type:
            info.flags.append(f"signature_{file_type}")
            
            # If extension doesn't match signature, suspicious
            if file_type == 'windows_executable' and ext not in {'exe', 'dll', 'sys'}:
                info.is_suspicious = True
                info.flags.append("extension_signature_mismatch")
    
    # Check content-type vs extension mismatch
    if content_type:
        ct_lower = content_type.lower()
        if 'image/' in ct_lower and ext in _EXECUTABLE_EXTENSIONS:
            info.is_suspicious = True
            info.flags.append("content_type_mismatch")
        if 'text/' in ct_lower and ext in _EXECUTABLE_EXTENSIONS:
            info.is_suspicious = True
            info.flags.append("content_type_mismatch")
    
    # Size anomalies
    if info.size_bytes < 100 and ext in _ARCHIVE_EXTENSIONS:
        info.flags.append("suspiciously_small_archive")
    
    if info.size_bytes > 25 * 1024 * 1024:  # > 25MB
        info.flags.append("very_large_attachment")
    
    # Calculate risk score
    risk = 0
    
    if info.is_executable:
        risk += 40
    if info.is_script:
        risk += 35
    if info.has_double_extension:
        risk += 30
    if info.is_document_with_macros:
        risk += 20
    if info.is_archive:
        risk += 5
    if "extension_signature_mismatch" in info.flags:
        risk += 25
    if "unicode_rtl_override" in info.flags:
        risk += 30
    if "suspicious_filename_pattern" in info.flags:
        risk += 15
    
    info.risk_score = min(risk, 60)
    
    return info


def analyze_attachments(
    attachments: List[Tuple[str, str, bytes]]
) -> AttachmentAnalysisResult:
    """Analyze multiple attachments.
    
    Args:
        attachments: List of (filename, content_type, data) tuples
        
    Returns:
        AttachmentAnalysisResult with analysis results
    """
    result = AttachmentAnalysisResult()
    result.total_attachments = len(attachments)
    
    for filename, content_type, data in attachments:
        info = analyze_attachment(filename, content_type, data)
        result.attachments.append(info)
        
        if info.is_suspicious:
            result.suspicious_count += 1
        if info.is_executable:
            result.executable_count += 1
        if info.is_archive:
            result.archive_count += 1
    
    # Set result flags
    if result.executable_count > 0:
        result.flags.append("contains_executable")
    
    if result.suspicious_count > 0:
        result.flags.append("suspicious_attachments")
    
    if result.archive_count > 0 and result.executable_count > 0:
        result.flags.append("executable_in_archive_suspected")
    
    if result.total_attachments > 5:
        result.flags.append("many_attachments")
    
    # Calculate total risk
    max_attachment_risk = max((a.risk_score for a in result.attachments), default=0)
    result.risk_score_contribution = min(max_attachment_risk, 60)
    
    return result


def quick_attachment_check(
    attachments: List[Tuple[str, str, int]]
) -> Dict[str, Any]:
    """Quick attachment check without full analysis.
    
    Args:
        attachments: List of (filename, content_type, size) tuples
        
    Returns:
        Dict with quick assessment
    """
    flags = []
    dangerous_count = 0
    
    for filename, content_type, size in attachments:
        ext = _get_file_extension(filename)
        
        if ext in _EXECUTABLE_EXTENSIONS:
            dangerous_count += 1
            flags.append(f"executable_{ext}")
        
        if ext in _SCRIPT_EXTENSIONS:
            dangerous_count += 1
            flags.append(f"script_{ext}")
        
        if _has_double_extension(filename):
            dangerous_count += 1
            flags.append("double_extension")
    
    return {
        "total": len(attachments),
        "dangerous_count": dangerous_count,
        "flags": flags,
        "risk_level": "high" if dangerous_count > 0 else "low"
    }

