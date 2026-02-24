"""Image analysis for QR codes, logos, and OCR text extraction."""
from __future__ import annotations

import base64
import io
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


@dataclass
class QRCodeResult:
    """Result from QR code analysis."""
    data: str
    is_url: bool = False
    url_domain: Optional[str] = None
    is_suspicious: bool = False
    flags: List[str] = field(default_factory=list)


@dataclass
class ImageAnalysisResult:
    """Result from image analysis."""
    total_images: int = 0
    images_analyzed: int = 0
    qr_codes: List[QRCodeResult] = field(default_factory=list)
    extracted_text: List[str] = field(default_factory=list)
    suspicious_images: List[str] = field(default_factory=list)
    brand_logos_detected: List[str] = field(default_factory=list)
    flags: List[str] = field(default_factory=list)
    risk_score_contribution: int = 0


# Suspicious URL patterns in QR codes
_SUSPICIOUS_QR_PATTERNS = [
    r'paypal.*verify',
    r'microsoft.*login',
    r'apple.*id',
    r'bank.*secure',
    r'account.*update',
    r'confirm.*payment',
]

# Brand keywords for logo detection
_BRAND_KEYWORDS = {
    'paypal', 'microsoft', 'google', 'apple', 'amazon', 'netflix',
    'facebook', 'instagram', 'twitter', 'linkedin', 'ebay',
    'chase', 'wells fargo', 'bank of america', 'citibank',
    'dhl', 'fedex', 'ups', 'usps',
}


def _extract_images_from_html(html: str) -> List[Dict[str, Any]]:
    """Extract image information from HTML."""
    images = []
    
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html, 'lxml')
        
        for img in soup.find_all('img'):
            img_info = {
                'src': img.get('src', ''),
                'alt': img.get('alt', ''),
                'width': img.get('width', ''),
                'height': img.get('height', ''),
            }
            images.append(img_info)
        
        # Also check for background images in inline styles
        for elem in soup.find_all(style=True):
            style = elem.get('style', '')
            bg_match = re.search(r'background[^:]*:\s*url\([\'"]?([^)]+)[\'"]?\)', style, re.I)
            if bg_match:
                images.append({
                    'src': bg_match.group(1),
                    'alt': '',
                    'width': '',
                    'height': '',
                    'type': 'background'
                })
    except Exception as e:
        logger.debug(f"Failed to extract images from HTML: {e}")
    
    return images


def _is_tracking_pixel(img_info: Dict[str, Any]) -> bool:
    """Check if image is a tracking pixel."""
    width = img_info.get('width', '')
    height = img_info.get('height', '')
    
    try:
        w = int(str(width).replace('px', ''))
        h = int(str(height).replace('px', ''))
        if w <= 1 and h <= 1:
            return True
    except (ValueError, TypeError):
        pass
    
    # Check for common tracking pixel patterns in URL
    src = img_info.get('src', '').lower()
    tracking_indicators = [
        'tracking', 'pixel', 'beacon', 'open', 'read',
        'impression', 'analytics', 'stat', 'count'
    ]
    
    return any(ind in src for ind in tracking_indicators)


def _decode_base64_image(data_url: str) -> Optional[bytes]:
    """Decode base64 image from data URL."""
    try:
        if not data_url.startswith('data:'):
            return None
        
        # Extract base64 data
        match = re.match(r'data:[^;]+;base64,(.+)', data_url)
        if match:
            return base64.b64decode(match.group(1))
    except Exception as e:
        logger.debug(f"Failed to decode base64 image: {e}")
    
    return None


def _analyze_qr_code_data(data: str) -> QRCodeResult:
    """Analyze QR code data for suspicious content."""
    result = QRCodeResult(data=data)
    
    # Check if it's a URL
    if data.startswith(('http://', 'https://', 'www.')):
        result.is_url = True
        
        try:
            parsed = urlparse(data if data.startswith('http') else f'https://{data}')
            result.url_domain = parsed.netloc.lower()
            
            # Check for suspicious patterns
            data_lower = data.lower()
            for pattern in _SUSPICIOUS_QR_PATTERNS:
                if re.search(pattern, data_lower):
                    result.is_suspicious = True
                    result.flags.append(f"suspicious_qr_pattern")
                    break
            
            # Check for IP address URLs
            if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', result.url_domain):
                result.is_suspicious = True
                result.flags.append("qr_ip_address_url")
            
            # Check for suspicious TLDs
            suspicious_tlds = {'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'click'}
            tld = result.url_domain.split('.')[-1] if '.' in result.url_domain else ''
            if tld in suspicious_tlds:
                result.is_suspicious = True
                result.flags.append("qr_suspicious_tld")
                
        except Exception:
            pass
    
    # Check for other suspicious data
    elif data.startswith('tel:') or data.startswith('sms:'):
        # Phone scams
        result.flags.append("qr_phone_link")
    elif '@' in data and '.' in data:
        # Email - could be phishing
        result.flags.append("qr_email_link")
    
    return result


async def analyze_qr_codes(image_data: bytes) -> List[QRCodeResult]:
    """Analyze image for QR codes."""
    results = []
    
    try:
        from PIL import Image
        from pyzbar import pyzbar
        
        # Open image
        img = Image.open(io.BytesIO(image_data))
        
        # Decode QR codes
        decoded = pyzbar.decode(img)
        
        for obj in decoded:
            if obj.type in ('QRCODE', 'QR_CODE'):
                data = obj.data.decode('utf-8', errors='ignore')
                result = _analyze_qr_code_data(data)
                results.append(result)
                
    except ImportError:
        logger.debug("pyzbar not installed, skipping QR code analysis")
    except Exception as e:
        logger.debug(f"QR code analysis failed: {e}")
    
    return results


async def extract_text_from_image(image_data: bytes) -> str:
    """Extract text from image using OCR."""
    try:
        import pytesseract
        from PIL import Image
        
        img = Image.open(io.BytesIO(image_data))
        text = pytesseract.image_to_string(img)
        return text.strip()
        
    except ImportError:
        logger.debug("pytesseract not installed, skipping OCR")
    except Exception as e:
        logger.debug(f"OCR failed: {e}")
    
    return ""


def _detect_brand_keywords(text: str) -> List[str]:
    """Detect brand keywords in text."""
    detected = []
    text_lower = text.lower()
    
    for brand in _BRAND_KEYWORDS:
        if brand in text_lower:
            detected.append(brand)
    
    return detected


async def analyze_email_images(
    html: str,
    attachments: Optional[List[Tuple[str, bytes]]] = None
) -> ImageAnalysisResult:
    """Analyze images in email for suspicious content.
    
    Args:
        html: Email HTML content
        attachments: List of (filename, data) tuples for image attachments
        
    Returns:
        ImageAnalysisResult with analysis findings
    """
    result = ImageAnalysisResult()
    
    # Extract images from HTML
    images = _extract_images_from_html(html)
    result.total_images = len(images)
    
    # Analyze HTML images
    tracking_count = 0
    for img_info in images:
        src = img_info.get('src', '')
        
        # Check for tracking pixels
        if _is_tracking_pixel(img_info):
            tracking_count += 1
            continue
        
        # Check for base64 embedded images
        if src.startswith('data:image'):
            result.images_analyzed += 1
            
            image_data = _decode_base64_image(src)
            if image_data:
                # Analyze for QR codes
                qr_results = await analyze_qr_codes(image_data)
                result.qr_codes.extend(qr_results)
                
                # Try OCR
                ocr_text = await extract_text_from_image(image_data)
                if ocr_text:
                    result.extracted_text.append(ocr_text[:500])
                    
                    # Detect brands
                    brands = _detect_brand_keywords(ocr_text)
                    result.brand_logos_detected.extend(brands)
        
        # Check for suspicious image hosting
        suspicious_hosts = ['imgur', 'postimg', 'imgbb', 'ibb.co', 'tinypic']
        for host in suspicious_hosts:
            if host in src.lower():
                result.flags.append("external_image_hosting")
                break
    
    # Analyze attachments
    if attachments:
        for filename, data in attachments:
            if filename.lower().endswith(('.png', '.jpg', '.jpeg', '.gif', '.bmp')):
                result.images_analyzed += 1
                
                # Analyze for QR codes
                qr_results = await analyze_qr_codes(data)
                result.qr_codes.extend(qr_results)
                
                # Try OCR
                ocr_text = await extract_text_from_image(data)
                if ocr_text:
                    result.extracted_text.append(ocr_text[:500])
                    
                    # Detect brands
                    brands = _detect_brand_keywords(ocr_text)
                    result.brand_logos_detected.extend(brands)
    
    # Set flags
    if tracking_count > 3:
        result.flags.append("multiple_tracking_pixels")
    
    if result.qr_codes:
        result.flags.append("qr_code_detected")
        
        suspicious_qr = [qr for qr in result.qr_codes if qr.is_suspicious]
        if suspicious_qr:
            result.flags.append("suspicious_qr_code")
    
    if result.total_images > 5 and not result.extracted_text:
        result.flags.append("image_heavy_email")
    
    if result.brand_logos_detected:
        result.flags.append("brand_logo_detected")
    
    # Calculate risk score
    risk_score = 0
    
    # Suspicious QR codes are high risk
    for qr in result.qr_codes:
        if qr.is_suspicious:
            risk_score += 25
        elif qr.is_url:
            risk_score += 10
    
    # Brand logos in images (potential impersonation)
    if result.brand_logos_detected:
        risk_score += 15
    
    # Image-heavy emails
    if "image_heavy_email" in result.flags:
        risk_score += 10
    
    # External image hosting
    if "external_image_hosting" in result.flags:
        risk_score += 5
    
    result.risk_score_contribution = min(risk_score, 50)
    
    return result


def quick_image_check(html: str) -> Dict[str, Any]:
    """Quick image analysis without heavy processing."""
    images = _extract_images_from_html(html)
    
    flags = []
    tracking_count = 0
    external_count = 0
    base64_count = 0
    
    for img in images:
        src = img.get('src', '')
        
        if _is_tracking_pixel(img):
            tracking_count += 1
        
        if src.startswith('http'):
            external_count += 1
        elif src.startswith('data:'):
            base64_count += 1
    
    if tracking_count > 3:
        flags.append("multiple_tracking_pixels")
    
    if external_count > 5:
        flags.append("many_external_images")
    
    if base64_count > 3:
        flags.append("many_embedded_images")
    
    if len(images) > 10:
        flags.append("excessive_images")
    
    return {
        "total_images": len(images),
        "tracking_pixels": tracking_count,
        "external_images": external_count,
        "embedded_images": base64_count,
        "flags": flags
    }

