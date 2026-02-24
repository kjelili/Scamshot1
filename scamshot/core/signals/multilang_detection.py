"""
Multi-Language Phishing Detection Module.

Detects phishing content in multiple languages:
- Language detection
- Translated phishing patterns
- Mixed language abuse (e.g., English headers, foreign body)
- Regional scam patterns
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

# Try to import langdetect, but gracefully handle if not available
try:
    from langdetect import detect, detect_langs, LangDetectException
    LANGDETECT_AVAILABLE = True
except ImportError:
    LANGDETECT_AVAILABLE = False


@dataclass
class LanguageInfo:
    """Information about detected language."""
    code: str  # ISO 639-1 code
    name: str
    confidence: float = 0.0


@dataclass 
class MultiLangResult:
    """Results from multi-language phishing detection."""
    primary_language: Optional[LanguageInfo] = None
    detected_languages: List[LanguageInfo] = field(default_factory=list)
    is_mixed_language: bool = False
    phishing_detected: bool = False
    scam_type: Optional[str] = None
    language_mismatch: bool = False  # e.g., claims to be from US bank but in Russian
    flags: List[str] = field(default_factory=list)
    matched_patterns: List[str] = field(default_factory=list)
    risk_score: int = 0


# Language code to name mapping
_LANGUAGE_NAMES = {
    "en": "English",
    "es": "Spanish",
    "fr": "French",
    "de": "German",
    "it": "Italian",
    "pt": "Portuguese",
    "ru": "Russian",
    "zh-cn": "Chinese (Simplified)",
    "zh-tw": "Chinese (Traditional)",
    "ja": "Japanese",
    "ko": "Korean",
    "ar": "Arabic",
    "hi": "Hindi",
    "tr": "Turkish",
    "pl": "Polish",
    "nl": "Dutch",
    "vi": "Vietnamese",
    "th": "Thai",
    "id": "Indonesian",
    "uk": "Ukrainian",
    "cs": "Czech",
    "ro": "Romanian",
    "sv": "Swedish",
    "no": "Norwegian",
    "da": "Danish",
    "fi": "Finnish",
    "el": "Greek",
    "he": "Hebrew",
    "hu": "Hungarian",
    "bg": "Bulgarian",
}

# Phishing patterns by language
_PHISHING_PATTERNS: Dict[str, Dict[str, List[str]]] = {
    "es": {  # Spanish
        "urgency": [
            r"urgente",
            r"inmediatamente",
            r"ahora mismo",
            r"última oportunidad",
            r"tiempo limitado",
            r"actúe ahora",
        ],
        "credential": [
            r"(verificar|confirmar)\s*(su\s*)?(cuenta|identidad|contraseña)",
            r"(ingrese|introduzca)\s*(su\s*)?(contraseña|credenciales)",
            r"actualizar\s*(sus?\s*)?(datos|información)",
            r"cuenta\s*(suspendida|bloqueada|restringida)",
        ],
        "threat": [
            r"(perderá|suspenderemos|cancelaremos)\s*(su\s*)?cuenta",
            r"acceso\s*(denegado|restringido|limitado)",
            r"actividad\s*(sospechosa|inusual)",
        ],
        "payment": [
            r"(pago|transferencia)\s*(urgente|inmediata)",
            r"(factura|cobro)\s*(pendiente|vencida)",
            r"(premio|lotería|ganador)",
        ],
    },
    "fr": {  # French
        "urgency": [
            r"urgent",
            r"immédiatement",
            r"maintenant",
            r"dernière chance",
            r"temps limité",
            r"agissez vite",
        ],
        "credential": [
            r"(vérifier|confirmer)\s*(votre\s*)?(compte|identité|mot de passe)",
            r"(entrez|saisissez)\s*(votre\s*)?(mot de passe|identifiants)",
            r"mettre à jour\s*(vos\s*)?(données|informations)",
            r"compte\s*(suspendu|bloqué|restreint)",
        ],
        "threat": [
            r"(vous perdrez|nous suspendrons|nous annulerons)\s*(votre\s*)?compte",
            r"accès\s*(refusé|restreint|limité)",
            r"activité\s*(suspecte|inhabituelle)",
        ],
        "payment": [
            r"(paiement|virement)\s*(urgent|immédiat)",
            r"(facture|prélèvement)\s*(en attente|en retard)",
            r"(prix|loterie|gagnant)",
        ],
    },
    "de": {  # German
        "urgency": [
            r"dringend",
            r"sofort",
            r"jetzt",
            r"letzte chance",
            r"begrenzte zeit",
            r"handeln sie schnell",
        ],
        "credential": [
            r"(verifizieren|bestätigen)\s*sie\s*(ihr\s*)?(konto|identität|passwort)",
            r"(geben|eingeben)\s*sie\s*(ihr\s*)?(passwort|anmeldedaten)",
            r"aktualisieren\s*sie\s*(ihre\s*)?(daten|informationen)",
            r"konto\s*(gesperrt|blockiert|eingeschränkt)",
        ],
        "threat": [
            r"(verlieren sie|sperren wir|kündigen wir)\s*(ihr\s*)?konto",
            r"zugang\s*(verweigert|eingeschränkt|begrenzt)",
            r"(verdächtige|ungewöhnliche)\s*aktivität",
        ],
        "payment": [
            r"(zahlung|überweisung)\s*(dringend|sofort)",
            r"(rechnung|abbuchung)\s*(ausstehend|überfällig)",
            r"(preis|lotterie|gewinner)",
        ],
    },
    "pt": {  # Portuguese
        "urgency": [
            r"urgente",
            r"imediatamente",
            r"agora",
            r"última chance",
            r"tempo limitado",
            r"aja agora",
        ],
        "credential": [
            r"(verificar|confirmar)\s*(sua\s*)?(conta|identidade|senha)",
            r"(digite|insira)\s*(sua\s*)?(senha|credenciais)",
            r"atualizar\s*(seus\s*)?(dados|informações)",
            r"conta\s*(suspensa|bloqueada|restrita)",
        ],
        "threat": [
            r"(perderá|suspenderemos|cancelaremos)\s*(sua\s*)?conta",
            r"acesso\s*(negado|restrito|limitado)",
            r"atividade\s*(suspeita|incomum)",
        ],
        "payment": [
            r"(pagamento|transferência)\s*(urgente|imediata)",
            r"(fatura|cobrança)\s*(pendente|vencida)",
            r"(prêmio|loteria|vencedor)",
        ],
    },
    "ru": {  # Russian (Cyrillic)
        "urgency": [
            r"срочно",
            r"немедленно",
            r"сейчас",
            r"последний шанс",
            r"ограниченное время",
            r"действуйте сейчас",
        ],
        "credential": [
            r"(подтвердите|проверьте)\s*(ваш\s*)?(аккаунт|личность|пароль)",
            r"(введите|укажите)\s*(ваш\s*)?(пароль|данные)",
            r"обновите\s*(ваши\s*)?(данные|информацию)",
            r"аккаунт\s*(заблокирован|приостановлен|ограничен)",
        ],
        "threat": [
            r"(потеряете|заблокируем|удалим)\s*(ваш\s*)?аккаунт",
            r"доступ\s*(запрещен|ограничен|заблокирован)",
            r"подозрительная\s*активность",
        ],
        "payment": [
            r"(платеж|перевод)\s*(срочный|немедленный)",
            r"(счет|оплата)\s*(ожидает|просрочен)",
            r"(приз|лотерея|победитель)",
        ],
    },
    "zh": {  # Chinese (Simplified)
        "urgency": [
            r"紧急",
            r"立即",
            r"马上",
            r"最后机会",
            r"限时",
            r"立刻行动",
        ],
        "credential": [
            r"(验证|确认).{0,5}(账户|身份|密码)",
            r"(输入|提供).{0,5}(密码|凭证)",
            r"更新.{0,5}(信息|资料)",
            r"账户.{0,5}(暂停|冻结|限制)",
        ],
        "threat": [
            r"(失去|暂停|关闭).{0,5}账户",
            r"访问.{0,5}(拒绝|限制)",
            r"可疑.{0,3}活动",
        ],
        "payment": [
            r"(付款|转账).{0,3}(紧急|立即)",
            r"(账单|费用).{0,3}(待处理|逾期)",
            r"(奖品|彩票|中奖)",
        ],
    },
    "ja": {  # Japanese
        "urgency": [
            r"緊急",
            r"直ちに",
            r"今すぐ",
            r"最後のチャンス",
            r"期間限定",
            r"今すぐ行動",
        ],
        "credential": [
            r"(確認|認証).{0,5}(アカウント|本人|パスワード)",
            r"(入力|提供).{0,5}(パスワード|認証情報)",
            r"(更新|変更).{0,5}(情報|データ)",
            r"アカウント.{0,5}(停止|凍結|制限)",
        ],
        "threat": [
            r"(失う|停止|削除).{0,5}アカウント",
            r"アクセス.{0,5}(拒否|制限)",
            r"不審.{0,3}(な|の).{0,3}活動",
        ],
        "payment": [
            r"(支払い|振込).{0,3}(緊急|即時)",
            r"(請求書|料金).{0,3}(未払い|期限切れ)",
            r"(賞品|宝くじ|当選)",
        ],
    },
    "ko": {  # Korean
        "urgency": [
            r"긴급",
            r"즉시",
            r"지금",
            r"마지막 기회",
            r"제한 시간",
            r"지금 행동",
        ],
        "credential": [
            r"(확인|인증).{0,5}(계정|신원|비밀번호)",
            r"(입력|제공).{0,5}(비밀번호|자격)",
            r"(업데이트|갱신).{0,5}(정보|데이터)",
            r"계정.{0,5}(정지|동결|제한)",
        ],
        "threat": [
            r"(잃을|정지|삭제).{0,5}계정",
            r"접근.{0,5}(거부|제한)",
            r"의심.{0,3}활동",
        ],
        "payment": [
            r"(결제|송금).{0,3}(긴급|즉시)",
            r"(청구서|요금).{0,3}(미결제|연체)",
            r"(상품|복권|당첨)",
        ],
    },
    "ar": {  # Arabic
        "urgency": [
            r"عاجل",
            r"فوراً",
            r"الآن",
            r"فرصة أخيرة",
            r"وقت محدود",
            r"تصرف الآن",
        ],
        "credential": [
            r"(تحقق|أكد).{0,10}(حسابك|هويتك|كلمة المرور)",
            r"(أدخل|قدم).{0,10}(كلمة المرور|بيانات)",
            r"تحديث.{0,10}(معلوماتك|بياناتك)",
            r"حساب.{0,10}(معلق|محظور|مقيد)",
        ],
        "threat": [
            r"(ستخسر|سنعلق|سنحذف).{0,10}حسابك",
            r"وصول.{0,10}(مرفوض|مقيد)",
            r"نشاط.{0,5}مشبوه",
        ],
        "payment": [
            r"(دفع|تحويل).{0,5}(عاجل|فوري)",
            r"(فاتورة|رسوم).{0,5}(معلقة|متأخرة)",
            r"(جائزة|يانصيب|فائز)",
        ],
    },
}

# Common English phrases that, when combined with foreign language, indicate suspicious translation
_ENGLISH_BRAND_PATTERNS = [
    r"paypal",
    r"microsoft",
    r"apple",
    r"google",
    r"amazon",
    r"netflix",
    r"facebook",
    r"instagram",
    r"whatsapp",
    r"bank of america",
    r"wells fargo",
    r"chase",
    r"citibank",
]


def _detect_language(text: str) -> Optional[Tuple[str, float]]:
    """Detect the primary language of the text."""
    if not LANGDETECT_AVAILABLE or len(text.strip()) < 20:
        return None
    
    try:
        langs = detect_langs(text)
        if langs:
            primary = langs[0]
            return (primary.lang, primary.prob)
    except:
        pass
    return None


def _simple_language_detection(text: str) -> Optional[str]:
    """Simple heuristic language detection when langdetect is not available."""
    text_lower = text.lower()
    
    # Check for Cyrillic characters (Russian, Ukrainian, etc.)
    if re.search(r'[\u0400-\u04FF]', text):
        return "ru"
    
    # Check for Chinese characters
    if re.search(r'[\u4e00-\u9fff]', text):
        return "zh"
    
    # Check for Japanese characters (Hiragana, Katakana)
    if re.search(r'[\u3040-\u309f\u30a0-\u30ff]', text):
        return "ja"
    
    # Check for Korean characters
    if re.search(r'[\uac00-\ud7af]', text):
        return "ko"
    
    # Check for Arabic characters
    if re.search(r'[\u0600-\u06ff]', text):
        return "ar"
    
    # Check for common Spanish words
    spanish_words = ["hola", "gracias", "cuenta", "verificar", "urgente", "inmediatamente"]
    if any(word in text_lower for word in spanish_words):
        return "es"
    
    # Check for common French words
    french_words = ["bonjour", "merci", "compte", "vérifier", "urgent", "immédiatement"]
    if any(word in text_lower for word in french_words):
        return "fr"
    
    # Check for common German words
    german_words = ["hallo", "danke", "konto", "verifizieren", "dringend", "sofort"]
    if any(word in text_lower for word in german_words):
        return "de"
    
    # Default to English
    return "en"


def _check_patterns(text: str, patterns: List[str]) -> List[str]:
    """Check which patterns match in the text."""
    matches = []
    for pattern in patterns:
        if re.search(pattern, text, re.IGNORECASE):
            matches.append(pattern)
    return matches


def _check_language_mismatch(text: str, from_header: str, detected_lang: str) -> bool:
    """Check if the language doesn't match claimed sender origin."""
    from_lower = from_header.lower()
    
    # US/UK brands but non-English content
    us_uk_brands = ["paypal", "amazon", "microsoft", "apple", "google", "netflix", 
                    "wells fargo", "bank of america", "chase", "citibank"]
    
    if any(brand in from_lower for brand in us_uk_brands):
        if detected_lang not in ["en"]:
            return True
    
    # German brands but non-German content
    german_brands = ["deutsche bank", "commerzbank", "sparkasse"]
    if any(brand in from_lower for brand in german_brands):
        if detected_lang not in ["de", "en"]:
            return True
    
    return False


def analyze_multilang(
    subject: str,
    body: str,
    from_header: str = "",
) -> MultiLangResult:
    """
    Analyze email for multi-language phishing indicators.
    
    Args:
        subject: Email subject line
        body: Email body text
        from_header: From header value
        
    Returns:
        MultiLangResult with detection findings
    """
    result = MultiLangResult()
    full_content = f"{subject} {body}"
    
    # Detect primary language
    if LANGDETECT_AVAILABLE:
        lang_result = _detect_language(full_content)
        if lang_result:
            lang_code, confidence = lang_result
            result.primary_language = LanguageInfo(
                code=lang_code,
                name=_LANGUAGE_NAMES.get(lang_code, lang_code.upper()),
                confidence=confidence
            )
            
            # Detect all languages if content is long enough
            try:
                all_langs = detect_langs(full_content)
                for lang in all_langs:
                    result.detected_languages.append(LanguageInfo(
                        code=lang.lang,
                        name=_LANGUAGE_NAMES.get(lang.lang, lang.lang.upper()),
                        confidence=lang.prob
                    ))
            except:
                pass
    else:
        # Use simple heuristic detection
        simple_lang = _simple_language_detection(full_content)
        if simple_lang:
            result.primary_language = LanguageInfo(
                code=simple_lang,
                name=_LANGUAGE_NAMES.get(simple_lang, simple_lang.upper()),
                confidence=0.7  # Lower confidence for heuristic
            )
    
    # Check for mixed language (subject in one language, body in another)
    if LANGDETECT_AVAILABLE:
        try:
            subject_lang = detect(subject) if len(subject) >= 10 else None
            body_lang = detect(body) if len(body) >= 50 else None
            if subject_lang and body_lang and subject_lang != body_lang:
                result.is_mixed_language = True
                result.flags.append(f"Mixed languages detected: subject ({subject_lang}) vs body ({body_lang})")
        except:
            pass
    
    # Check for multiple languages in detected_languages
    if len(result.detected_languages) > 1:
        primary_conf = result.detected_languages[0].confidence if result.detected_languages else 0
        secondary_conf = result.detected_languages[1].confidence if len(result.detected_languages) > 1 else 0
        if secondary_conf > 0.2:  # Significant secondary language
            result.is_mixed_language = True
            if not any("Mixed languages" in f for f in result.flags):
                result.flags.append(f"Multiple languages detected in content")
    
    # Check for phishing patterns in detected language
    if result.primary_language:
        lang_code = result.primary_language.code
        if lang_code in _PHISHING_PATTERNS:
            patterns = _PHISHING_PATTERNS[lang_code]
            
            for category, category_patterns in patterns.items():
                matches = _check_patterns(full_content, category_patterns)
                if matches:
                    result.phishing_detected = True
                    result.matched_patterns.extend(matches[:3])  # Top 3 per category
                    
                    if category == "credential":
                        result.scam_type = "credential_phishing"
                        result.flags.append(f"Credential phishing patterns in {result.primary_language.name}")
                    elif category == "payment":
                        result.scam_type = "payment_scam"
                        result.flags.append(f"Payment scam patterns in {result.primary_language.name}")
                    elif category == "urgency":
                        result.flags.append(f"Urgency tactics in {result.primary_language.name}")
                    elif category == "threat":
                        result.flags.append(f"Threat/fear tactics in {result.primary_language.name}")
    
    # Check for language mismatch with claimed sender
    if result.primary_language and from_header:
        if _check_language_mismatch(body, from_header, result.primary_language.code):
            result.language_mismatch = True
            result.flags.append(f"Language mismatch: Email claims to be from English-speaking brand but content is in {result.primary_language.name}")
    
    # Check for English brand names in non-English phishing
    if result.primary_language and result.primary_language.code != "en":
        for brand_pattern in _ENGLISH_BRAND_PATTERNS:
            if re.search(brand_pattern, full_content, re.IGNORECASE):
                result.flags.append(f"English brand '{brand_pattern}' mentioned in {result.primary_language.name} content")
                break
    
    # Calculate risk score
    risk = 0
    
    if result.phishing_detected:
        risk += 25
    if result.is_mixed_language:
        risk += 10
    if result.language_mismatch:
        risk += 20
    if result.scam_type == "credential_phishing":
        risk += 15
    if result.scam_type == "payment_scam":
        risk += 15
    
    result.risk_score = min(risk, 50)  # Cap at 50 as supporting evidence
    
    return result

