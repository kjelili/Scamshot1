"""HTML structure analysis for detecting evasion techniques."""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from bs4 import BeautifulSoup, Comment


@dataclass
class HtmlAnalysisResult:
    """Results from HTML structure analysis."""
    flags: List[str] = field(default_factory=list)
    hidden_text_samples: List[str] = field(default_factory=list)
    suspicious_scripts: List[str] = field(default_factory=list)
    obfuscation_indicators: List[str] = field(default_factory=list)
    risk_score_contribution: int = 0  # Contribution to overall risk score


# Patterns for detecting hidden content
_HIDDEN_CSS_PATTERNS = [
    re.compile(r"display\s*:\s*none", re.I),
    re.compile(r"visibility\s*:\s*hidden", re.I),
    re.compile(r"opacity\s*:\s*0[^.]", re.I),
    re.compile(r"font-size\s*:\s*0", re.I),
    re.compile(r"height\s*:\s*0", re.I),
    re.compile(r"width\s*:\s*0", re.I),
    re.compile(r"position\s*:\s*absolute.*?(?:left|top)\s*:\s*-\d+", re.I | re.DOTALL),
    re.compile(r"color\s*:\s*(#fff|white|#ffffff)", re.I),
    re.compile(r"overflow\s*:\s*hidden", re.I),
    # NEW: Additional CSS hiding tricks
    re.compile(r"transform\s*:\s*scale\s*\(\s*0", re.I),  # Scale to 0
    re.compile(r"transform\s*:\s*translate[XY]?\s*\(\s*-?\d{4,}", re.I),  # Move way off-screen
    re.compile(r"clip\s*:\s*rect\s*\(\s*0", re.I),  # Clip to nothing
    re.compile(r"clip-path\s*:\s*(?:inset|circle)\s*\(\s*(?:100|50)%", re.I),  # Clip-path hide
    re.compile(r"text-indent\s*:\s*-\d{3,}", re.I),  # Large negative text indent
    re.compile(r"letter-spacing\s*:\s*-\d{2,}", re.I),  # Negative letter spacing
    re.compile(r"line-height\s*:\s*0", re.I),  # Zero line height
    re.compile(r"filter\s*:\s*opacity\s*\(\s*0", re.I),  # Filter opacity
    re.compile(r"max-height\s*:\s*0", re.I),  # Max-height 0
    re.compile(r"max-width\s*:\s*0", re.I),  # Max-width 0
]

# Patterns for detecting color tricks (text same color as background)
_COLOR_TRICK_PATTERNS = [
    # White on white
    re.compile(r"color\s*:\s*(#fff|white|#ffffff).*background[^:]*:\s*(#fff|white|#ffffff)", re.I | re.DOTALL),
    re.compile(r"background[^:]*:\s*(#fff|white|#ffffff).*color\s*:\s*(#fff|white|#ffffff)", re.I | re.DOTALL),
]

# Zero-width characters
_ZERO_WIDTH_CHARS = [
    '\u200b',  # Zero-width space
    '\u200c',  # Zero-width non-joiner
    '\u200d',  # Zero-width joiner
    '\ufeff',  # Zero-width no-break space (BOM)
    '\u2060',  # Word joiner
    '\u180e',  # Mongolian vowel separator
]

# RTL override and directional characters (used for text obfuscation)
_DIRECTIONAL_CHARS = [
    '\u202a',  # Left-to-Right Embedding
    '\u202b',  # Right-to-Left Embedding
    '\u202c',  # Pop Directional Formatting
    '\u202d',  # Left-to-Right Override
    '\u202e',  # Right-to-Left Override (very dangerous!)
    '\u2066',  # Left-to-Right Isolate
    '\u2067',  # Right-to-Left Isolate
    '\u2068',  # First Strong Isolate
    '\u2069',  # Pop Directional Isolate
]

# Confusable characters mapping (common homographs)
_CONFUSABLE_CHARS = {
    # Latin lookalikes (Cyrillic/Greek)
    'а': 'a (Cyrillic)',
    'е': 'e (Cyrillic)',
    'о': 'o (Cyrillic)',
    'р': 'p (Cyrillic)',
    'с': 'c (Cyrillic)',
    'у': 'y (Cyrillic)',
    'х': 'x (Cyrillic)',
    'ⅰ': 'i (Roman numeral)',
    'ⅼ': 'l (Roman numeral)',
    'ⅿ': 'm (Roman numeral)',
    'ν': 'v (Greek)',
    'ο': 'o (Greek)',
    'ρ': 'p (Greek)',
    # Fullwidth characters
    'ａ': 'a (Fullwidth)',
    'Ａ': 'A (Fullwidth)',
    # Special confusables
    'ǃ': '! (Latin letter click)',
    'ꞁ': 'l (Latin small letter script)',
    'ℓ': 'l (Script small L)',
    '⁰': '0 (Superscript)',
    '¹': '1 (Superscript)',
}


def _detect_hidden_text(soup: BeautifulSoup) -> Tuple[List[str], List[str]]:
    """Detect hidden text in HTML using CSS tricks."""
    flags = []
    samples = []
    
    # Check inline styles for hidden content
    for element in soup.find_all(style=True):
        style = element.get('style', '')
        text = element.get_text(strip=True)
        
        if not text:
            continue
        
        for pattern in _HIDDEN_CSS_PATTERNS:
            if pattern.search(style):
                flags.append(f"hidden_text_css: {pattern.pattern[:30]}")
                if text and len(samples) < 5:
                    samples.append(text[:100])
                break
    
    # Check for font-size:0 or very small fonts
    for element in soup.find_all(style=re.compile(r"font-size\s*:\s*[01](px|pt|em)?", re.I)):
        text = element.get_text(strip=True)
        if text:
            flags.append("hidden_text_zero_font")
            if len(samples) < 5:
                samples.append(text[:100])
    
    # Check <style> blocks for hidden class definitions
    for style_tag in soup.find_all('style'):
        style_content = style_tag.string or ""
        for pattern in _HIDDEN_CSS_PATTERNS:
            if pattern.search(style_content):
                flags.append("hidden_css_class_definition")
                break
    
    return flags, samples


def _detect_image_only_email(soup: BeautifulSoup, text_content: str) -> List[str]:
    """Detect emails that are mostly images (used to evade text analysis)."""
    flags = []
    
    # Count images
    images = soup.find_all('img')
    image_count = len(images)
    
    # Count actual text content
    text_length = len(text_content.strip()) if text_content else 0
    
    # If lots of images but little text, it's suspicious
    if image_count > 0 and text_length < 100:
        flags.append("image_only_email")
    
    if image_count >= 3 and text_length < 200:
        flags.append("high_image_to_text_ratio")
    
    # Check for tracking pixels (1x1 images)
    for img in images:
        width = img.get('width', '')
        height = img.get('height', '')
        
        if (width in ['1', '0'] or height in ['1', '0']):
            flags.append("tracking_pixel_detected")
            break
    
    return flags


def _detect_obfuscation(soup: BeautifulSoup, html: str) -> Tuple[List[str], List[str]]:
    """Detect HTML obfuscation techniques."""
    flags = []
    indicators = []
    
    # Check for zero-width characters
    zero_width_count = 0
    for char in _ZERO_WIDTH_CHARS:
        count = html.count(char)
        if count > 0:
            zero_width_count += count
    if zero_width_count > 0:
        flags.append("zero_width_characters")
        indicators.append(f"Found {zero_width_count} zero-width characters")
        if zero_width_count > 10:
            flags.append("excessive_zero_width_chars")
            indicators.append("Excessive zero-width chars - likely intentional obfuscation")
    
    # Check for RTL/directional override characters (very dangerous!)
    for char in _DIRECTIONAL_CHARS:
        if char in html:
            flags.append("directional_override_chars")
            indicators.append(f"Found directional override: U+{ord(char):04X}")
            if char == '\u202e':  # RTL Override is particularly dangerous
                flags.append("rtl_override_detected")
                indicators.append("RTL Override character can reverse displayed text!")
            break
    
    # Check for confusable/homograph characters
    confusables_found = []
    for char, description in _CONFUSABLE_CHARS.items():
        if char in html:
            confusables_found.append(f"{char} = {description}")
    if confusables_found:
        flags.append("confusable_characters")
        indicators.extend(confusables_found[:5])
        if len(confusables_found) >= 3:
            flags.append("multiple_confusables")
            indicators.append(f"Found {len(confusables_found)} confusable characters - likely homograph attack")
    
    # Check for HTML entities used for obfuscation
    entity_pattern = re.compile(r'&#x?[0-9a-f]+;', re.I)
    entities = entity_pattern.findall(html)
    if len(entities) > 20:  # Excessive use of HTML entities
        flags.append("excessive_html_entities")
        indicators.append(f"Found {len(entities)} HTML entities")
    
    # Check for numeric character references encoding letters (obfuscation technique)
    # e.g., &#112;&#97;&#121; = "pay"
    letter_entities = re.findall(r'&#([0-9]{2,3});', html)
    if len(letter_entities) > 10:
        # Check if they're in the ASCII letter range
        letter_chars = [int(e) for e in letter_entities if 65 <= int(e) <= 122]
        if len(letter_chars) > 5:
            flags.append("entity_encoded_text")
            indicators.append("Text encoded as numeric entities (evasion technique)")
    
    # Check for Base64 encoded content in data: URLs
    base64_pattern = re.compile(r'data:[^;]+;base64,([A-Za-z0-9+/=]+)', re.I)
    base64_matches = base64_pattern.findall(html)
    if base64_matches:
        for match in base64_matches[:3]:  # Check first 3
            try:
                decoded = base64.b64decode(match).decode('utf-8', errors='ignore')
                if any(word in decoded.lower() for word in ['script', 'onclick', 'javascript', 'eval', 'exec']):
                    flags.append("base64_encoded_script")
                    indicators.append("Base64 encoded script content detected")
                # Check for URLs in base64
                if any(proto in decoded.lower() for proto in ['http://', 'https://']):
                    flags.append("base64_encoded_url")
                    indicators.append("Base64 encoded URL detected")
            except Exception:
                pass
    
    # Check for excessive comments (used to break up malicious content)
    comments = soup.find_all(string=lambda text: isinstance(text, Comment))
    if len(comments) > 10:
        flags.append("excessive_html_comments")
        indicators.append(f"Found {len(comments)} HTML comments")
    # Check for comments breaking up words
    comment_split_pattern = re.compile(r'[a-z]<!--.*?-->[a-z]', re.I | re.DOTALL)
    if comment_split_pattern.search(html):
        flags.append("comment_splitting_words")
        indicators.append("HTML comments used to split words (evasion technique)")
    
    # Check for invisible elements with content
    invisible_tags = ['marquee', 'blink']  # Old/deprecated but sometimes used
    for tag in invisible_tags:
        if soup.find(tag):
            flags.append(f"deprecated_tag_{tag}")
            indicators.append(f"Deprecated HTML tag <{tag}> found")
    
    # Check for unicode tricks in text
    for text_element in soup.find_all(string=True):
        text = str(text_element)
        # Homograph detection (Cyrillic/Greek letters that look like Latin)
        if re.search(r'[\u0400-\u04FF\u0370-\u03FF]', text):  # Cyrillic or Greek
            # Check if mixed with Latin
            if re.search(r'[a-zA-Z]', text):
                flags.append("homograph_attack_possible")
                indicators.append("Mixed script detected (possible homograph)")
                break
    
    # Check for punycode in displayed text (ACE encoding)
    if 'xn--' in html.lower():
        flags.append("punycode_detected")
        indicators.append("Punycode (internationalized domain) detected - verify legitimacy")
    
    # Check for URL encoding in visible text (shouldn't be there)
    if re.search(r'%[0-9A-Fa-f]{2}%[0-9A-Fa-f]{2}', html):
        # Multiple sequential URL encoded chars in HTML is suspicious
        flags.append("url_encoding_in_content")
        indicators.append("URL-encoded content in HTML body")
    
    return flags, indicators


def _detect_suspicious_scripts(soup: BeautifulSoup) -> List[str]:
    """Detect suspicious JavaScript and event handlers."""
    suspicious = []
    
    # Dangerous JavaScript patterns
    _DANGEROUS_JS_PATTERNS = [
        'document.cookie', 'localstorage', 'sessionstorage',
        'eval(', 'atob(', 'btoa(', 'fromcharcode',
        'window.location', 'document.write',
        'innerhtml', 'outerhtml',  # XSS vectors
        'settimeout', 'setinterval',  # Delayed execution
        'function.constructor', 'new function',  # Dynamic function creation
        'xmlhttprequest', 'fetch(',  # External requests
        'webkiturl', 'createobjecturl',  # Blob URLs
        'navigator.', 'screen.',  # Fingerprinting
        'getelementby', 'queryselector',  # DOM manipulation
        'credentials', 'password',  # Credential access
    ]
    
    # Check for script tags
    scripts = soup.find_all('script')
    for script in scripts:
        content = script.string or ""
        content_lower = content.lower()
        
        # Check for dangerous patterns
        for dangerous in _DANGEROUS_JS_PATTERNS:
            if dangerous in content_lower:
                suspicious.append("dangerous_script_detected")
                break
        
        # Check for obfuscated JavaScript
        if any(obf in content_lower for obf in ['\\x', '\\u', 'string.fromcharcode']):
            suspicious.append("obfuscated_javascript")
        
        # Check for suspicious string operations (often used to hide malicious code)
        if re.search(r'\.split\([\'"][^\'"]+[\'"]\)\.reverse\(\)\.join', content_lower):
            suspicious.append("string_reversal_obfuscation")
        
        # Check for base64 decoding in script
        if 'atob' in content_lower or 'btoa' in content_lower:
            suspicious.append("base64_js_operations")
    
    # Check for inline event handlers - expanded list
    event_handlers = [
        'onclick', 'ondblclick', 'onmousedown', 'onmouseup', 'onmouseover', 
        'onmousemove', 'onmouseout', 'onmouseenter', 'onmouseleave',
        'onkeydown', 'onkeypress', 'onkeyup',
        'onload', 'onerror', 'onabort',
        'onfocus', 'onblur', 'onchange', 'oninput', 'onsubmit', 'onreset',
        'onscroll', 'onresize',
        'oncopy', 'oncut', 'onpaste',
        'ondrag', 'ondrop',
        'onbeforeunload', 'onunload',
        'ontouchstart', 'ontouchend', 'ontouchmove',
        'onpointerdown', 'onpointerup',
        'onauxclick', 'oncontextmenu',
    ]
    
    handler_count = 0
    for handler in event_handlers:
        elements = soup.find_all(attrs={handler: True})
        if elements:
            handler_count += len(elements)
            suspicious.append(f"inline_event_handler_{handler}")
    
    if handler_count > 5:
        suspicious.append("excessive_event_handlers")
    
    # Check for form actions to suspicious URLs
    forms = soup.find_all('form')
    for form in forms:
        action = form.get('action', '')
        method = form.get('method', '').lower()
        
        if action and not action.startswith(('/', '#', 'mailto:')):
            if 'http' in action.lower():
                suspicious.append("external_form_action")
            # Check for data: URL in form action (very suspicious)
            if action.lower().startswith('data:'):
                suspicious.append("data_url_form_action")
        
        # POST to external is more suspicious
        if method == 'post' and action and 'http' in action.lower():
            suspicious.append("external_post_form")
        
        # Hidden form fields with suspicious names
        hidden_inputs = form.find_all('input', type='hidden')
        for hidden in hidden_inputs:
            name = (hidden.get('name', '') or '').lower()
            if any(s in name for s in ['password', 'pwd', 'pass', 'credit', 'card', 'ssn', 'cvv']):
                suspicious.append("suspicious_hidden_field")
    
    # Check for iframes (often used for clickjacking or loading malicious content)
    iframes = soup.find_all('iframe')
    for iframe in iframes:
        src = iframe.get('src', '')
        # Hidden iframes
        style = iframe.get('style', '')
        if any(hide in style.lower() for hide in ['display:none', 'visibility:hidden', 'width:0', 'height:0']):
            suspicious.append("hidden_iframe")
        if src and 'http' in src.lower():
            suspicious.append("external_iframe")
    
    # Check for meta refresh redirects
    meta_refresh = soup.find('meta', attrs={'http-equiv': re.compile(r'refresh', re.I)})
    if meta_refresh:
        content = meta_refresh.get('content', '')
        if 'url=' in content.lower():
            suspicious.append("meta_refresh_redirect")
    
    return suspicious


def _detect_link_manipulation(soup: BeautifulSoup) -> List[str]:
    """Detect link manipulation techniques."""
    flags = []
    
    # Expanded URL shortener list
    _URL_SHORTENERS = [
        'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
        'adf.ly', 'bc.vc', 'j.mp', 'tiny.cc', 'shorte.st', 'clk.sh', 'cutt.ly',
        'rb.gy', 'shorturl.at', 'v.gd', 'qr.ae', 'urlzs.com', 'lnkd.in',
        'rebrand.ly', 'bl.ink', 'short.io', 'link.click', 'chilp.it',
    ]
    
    link_count = 0
    suspicious_link_count = 0
    
    for link in soup.find_all('a', href=True):
        href = link.get('href', '')
        text = link.get_text(strip=True)
        link_count += 1
        
        # Check for javascript: URLs
        if href.lower().startswith('javascript:'):
            flags.append("javascript_url")
            suspicious_link_count += 1
        
        # Check for data: URLs in links
        if href.lower().startswith('data:'):
            flags.append("data_url_in_link")
            suspicious_link_count += 1
        
        # Check for URL shorteners in href
        href_lower = href.lower()
        for shortener in _URL_SHORTENERS:
            if shortener in href_lower:
                flags.append("url_shortener_in_link")
                suspicious_link_count += 1
                break
        
        # Check for IP addresses in URLs (suspicious)
        if re.search(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', href):
            flags.append("ip_address_in_url")
            suspicious_link_count += 1
        
        # Check for link text mismatch (displayed URL differs from actual href)
        if text and re.match(r'https?://', text):
            # Text looks like a URL
            text_domain = re.search(r'https?://([^/]+)', text)
            href_domain = re.search(r'https?://([^/]+)', href)
            if text_domain and href_domain:
                if text_domain.group(1).lower() != href_domain.group(1).lower():
                    flags.append("link_text_mismatch")
                    suspicious_link_count += 1
        
        # Check for @ in URL (can be used to hide real domain)
        # e.g., http://legitimate.com@evil.com
        if '@' in href and '://' in href:
            flags.append("at_sign_in_url")
            suspicious_link_count += 1
        
        # Check for port numbers in URL (unusual for legitimate emails)
        if re.search(r'https?://[^/:]+:\d{4,5}', href):
            flags.append("unusual_port_in_url")
            suspicious_link_count += 1
        
        # Check for double slashes in path (URL obfuscation)
        if re.search(r'https?://[^/]+//[^/]', href):
            flags.append("double_slash_obfuscation")
            suspicious_link_count += 1
        
        # Check for excessive subdomains (suspicious)
        domain_match = re.search(r'https?://([^/]+)', href)
        if domain_match:
            domain = domain_match.group(1)
            subdomain_count = domain.count('.')
            if subdomain_count >= 4:
                flags.append("excessive_subdomains")
                suspicious_link_count += 1
        
        # Check for URL encoding in domain (obfuscation)
        if re.search(r'https?://[^/]*%[0-9a-f]{2}', href.lower()):
            flags.append("encoded_domain")
            suspicious_link_count += 1
        
        # Check for suspicious TLDs
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.club', '.work', '.click']
        for tld in suspicious_tlds:
            if href_lower.endswith(tld) or tld + '/' in href_lower:
                flags.append("suspicious_tld_in_link")
                suspicious_link_count += 1
                break
        
        # Check for buttons/images styled as text links (clickjacking)
        if link.find('img') or link.find('button'):
            # Image or button inside link
            if not text or len(text) < 3:
                flags.append("image_only_link")
    
    # Flag if high percentage of links are suspicious
    if link_count > 0 and suspicious_link_count > 0:
        suspicious_ratio = suspicious_link_count / link_count
        if suspicious_ratio > 0.5 and link_count >= 2:
            flags.append("majority_suspicious_links")
    
    return flags


def _is_legitimate_outlook_email(html: str) -> bool:
    """Check if HTML is from a legitimate Microsoft Outlook/Exchange email.
    
    Outlook emails have specific markers that indicate legitimate corporate email,
    not phishing. This helps reduce false positives for enterprise emails.
    """
    html_lower = html.lower()
    
    # Outlook-specific markers
    outlook_markers = [
        "x-ms-",  # Microsoft Exchange headers in HTML
        "microsoft office",
        "msoffice",
        "mso-",  # Microsoft Office styling
        "urn:schemas-microsoft-com",
        "progid:word.document",
        "xmlns:o=\"urn:schemas-microsoft-com:office",
        "microsoft outlook",
        "cwlp",  # Outlook message ID pattern
        "gbrp302",  # Exchange server pattern
    ]
    
    marker_count = sum(1 for marker in outlook_markers if marker in html_lower)
    
    # If we find multiple Outlook markers, it's likely a legitimate email
    return marker_count >= 2


def analyze_html_structure(html: str, text_content: str = "") -> HtmlAnalysisResult:
    """Analyze HTML structure for phishing evasion techniques.
    
    Args:
        html: Raw HTML content
        text_content: Plain text version of the email
        
    Returns:
        HtmlAnalysisResult with flags and risk contribution
    """
    if not html or not html.strip():
        return HtmlAnalysisResult()
    
    try:
        soup = BeautifulSoup(html, 'lxml')
    except Exception:
        try:
            soup = BeautifulSoup(html, 'html.parser')
        except Exception:
            return HtmlAnalysisResult()
    
    all_flags = []
    hidden_samples = []
    scripts = []
    obfuscation = []
    
    # Check if this is a legitimate Outlook/Exchange email
    is_outlook_email = _is_legitimate_outlook_email(html)
    
    # Run all detection functions
    hidden_flags, hidden_text = _detect_hidden_text(soup)
    all_flags.extend(hidden_flags)
    hidden_samples.extend(hidden_text)
    
    image_flags = _detect_image_only_email(soup, text_content)
    all_flags.extend(image_flags)
    
    obf_flags, obf_indicators = _detect_obfuscation(soup, html)
    all_flags.extend(obf_flags)
    obfuscation.extend(obf_indicators)
    
    script_flags = _detect_suspicious_scripts(soup)
    all_flags.extend(script_flags)
    scripts.extend(script_flags)
    
    link_flags = _detect_link_manipulation(soup)
    all_flags.extend(link_flags)
    
    # Calculate risk score contribution
    risk_score = 0
    
    # Critical severity flags (+25 each) - Strong indicators of malicious intent
    critical_severity = [
        'rtl_override_detected',  # Can completely reverse text display
        'base64_encoded_script',  # Hidden malicious code
        'multiple_confusables',  # Clear homograph attack
        'hidden_iframe',  # Clickjacking/loading malicious content
        'data_url_form_action',  # Exfiltrating data via data: URL
        'link_text_mismatch',  # Classic phishing technique
        'at_sign_in_url',  # URL obfuscation to hide real domain
    ]
    for flag in set(all_flags):
        if any(c in flag for c in critical_severity):
            risk_score += 25
    
    # High severity flags (+20 each)
    high_severity = [
        'hidden_text_css', 'hidden_text_zero_font', 
        'homograph_attack_possible', 'dangerous_script_detected', 
        'ip_address_in_url', 'directional_override_chars',
        'obfuscated_javascript', 'string_reversal_obfuscation',
        'external_post_form', 'suspicious_hidden_field',
        'comment_splitting_words', 'entity_encoded_text',
        'majority_suspicious_links', 'meta_refresh_redirect',
    ]
    for flag in set(all_flags):
        if any(h in flag for h in high_severity):
            risk_score += 20
    
    # Medium severity flags (+10 each)
    medium_severity = [
        'image_only_email', 'zero_width_characters', 'external_form_action',
        'javascript_url', 'data_url_in_link', 'hidden_css_class_definition',
        'confusable_characters', 'base64_js_operations',
        'external_iframe', 'excessive_event_handlers',
        'excessive_subdomains', 'encoded_domain',
        'suspicious_tld_in_link', 'base64_encoded_url',
        'double_slash_obfuscation', 'unusual_port_in_url',
        'punycode_detected', 'url_encoding_in_content',
    ]
    for flag in set(all_flags):
        if any(m in flag for m in medium_severity):
            risk_score += 10
    
    # Low severity flags (+5 each)
    low_severity = [
        'tracking_pixel_detected', 'excessive_html_comments', 'url_shortener_in_link',
        'excessive_html_entities', 'high_image_to_text_ratio',
        'image_only_link', 'excessive_zero_width_chars',
    ]
    
    # === OUTLOOK EMAIL ADJUSTMENT ===
    # Legitimate Microsoft Outlook/Exchange emails often trigger false positives
    # due to their complex HTML formatting. Reduce risk score for such emails.
    if is_outlook_email:
        # Remove/reduce scores for common Outlook false positives
        false_positive_flags = [
            'hidden_text_zero_font',  # Outlook uses font-size:0 for formatting
            'hidden_text_css',  # CSS formatting in Outlook
            'zero_width_characters',  # Common in rich text formatting
            'excessive_html_entities',  # Outlook encodes many entities
            'encoded_domain',  # mailto: links get encoded
        ]
        
        # Count how many false-positive-prone flags we found
        fp_flag_count = sum(1 for flag in all_flags if any(fp in flag for fp in false_positive_flags))
        
        if fp_flag_count > 0:
            # Reduce score by 60% for Outlook emails with common formatting patterns
            risk_score = int(risk_score * 0.4)
            all_flags.append("outlook_email_formatting_detected")
    for flag in set(all_flags):
        if any(low in flag for low in low_severity):
            risk_score += 5
    
    # Inline event handlers (+8 each)
    for flag in set(all_flags):
        if flag.startswith('inline_event_handler'):
            risk_score += 8
    
    # Deprecated tags (+3 each)
    for flag in set(all_flags):
        if flag.startswith('deprecated_tag_'):
            risk_score += 3
    
    return HtmlAnalysisResult(
        flags=list(set(all_flags)),
        hidden_text_samples=hidden_samples[:5],
        suspicious_scripts=scripts,
        obfuscation_indicators=obfuscation,
        risk_score_contribution=min(risk_score, 50),  # Cap at 50
    )

