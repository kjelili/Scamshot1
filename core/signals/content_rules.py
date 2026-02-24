from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List


@dataclass(frozen=True)
class ContentRulesResult:
    flags: List[str]
    excerpts: List[str]
    language: str
    artifacts_requested: List[str]  # What the email is asking for (password, card, etc.)


# Enhanced patterns for credential capture
_CREDENTIAL_PATTERNS = [
    re.compile(r"\b(verify\s+your\s+account|confirm\s+your\s+identity|update\s+your\s+password|reset\s+password)\b", re.I),
    re.compile(r"\b(one[- ]time\s+code|otp|verification\s+code|security\s+code)\b", re.I),
    re.compile(r"\b(login\s+to\s+verify|sign\s+in\s+to\s+confirm|click\s+to\s+verify)\b", re.I),
    re.compile(r"\b(update\s+billing|update\s+payment|update\s+card|expired\s+card)\b", re.I),
    re.compile(r"\b(account\s+(suspended|locked|closed|disabled)|suspended\s+account|locked\s+account)\b", re.I),
]

# Artifact extraction patterns (what they're asking for)
_ARTIFACT_PATTERNS = {
    "password": re.compile(r"\b(password|passcode|pin|pwd)\b", re.I),
    "card": re.compile(r"\b(credit\s+card|debit\s+card|card\s+number|cvv|cvc|expiration)\b", re.I),
    "bank": re.compile(r"\b(bank\s+account|routing\s+number|account\s+number|swift\s+code|iban)\b", re.I),
    "gift_card": re.compile(r"\b(gift\s+card|itunes|google\s+play|amazon\s+gift|steam\s+card)\b", re.I),
    "crypto": re.compile(r"\b(bitcoin|btc|ethereum|eth|crypto|wallet\s+address|cryptocurrency)\b", re.I),
    "ssn": re.compile(r"\b(social\s+security|ssn|tax\s+id|ein)\b", re.I),
}

# Urgency patterns
_URGENCY_PATTERNS = [
    re.compile(r"\b(urgent|immediately|asap|right\s+now|within\s+24\s*hours|today|final\s+notice)\b", re.I),
    re.compile(r"\b(act\s+now|don't\s+delay|expires\s+soon|limited\s+time)\b", re.I),
]

# Consequence patterns (what happens if you don't act)
_CONSEQUENCE_PATTERNS = [
    re.compile(r"\b(account\s+will\s+be\s+(closed|suspended|locked|deleted))\b", re.I),
    re.compile(r"\b(service\s+will\s+be\s+(terminated|discontinued|cancelled))\b", re.I),
    re.compile(r"\b(legal\s+action|report\s+to\s+authorities|police|fbi|irs)\b", re.I),
    re.compile(r"\b(overdue|past\s+due|payment\s+required|bill\s+unpaid)\b", re.I),
]

_PATTERNS = [
    ("urgency", re.compile(r"\b(urgent|immediately|asap|within\s+24\s*hours|final\s+notice|act\s+now)\b", re.I)),
    ("credential_request", re.compile(r"\b(password|passcode|one[- ]time\s+code|otp|login|verify\s+your\s+account)\b", re.I)),
    ("payment_request", re.compile(r"\b(bitcoin|wire\s+transfer|gift\s+card|crypto|bank\s+details|routing\s+number)\b", re.I)),
    ("threats", re.compile(r"\b(account\s+will\s+be\s+(closed|suspended|locked)|legal\s+action|report\s+to)\b", re.I)),
    ("impersonation", re.compile(r"\b(paypal|microsoft|google|apple|amazon|outlook|office\s*365)\b", re.I)),
]


def _best_effort_language(text: str) -> str:
    # MVP: don't add heavy deps. Simple heuristic.
    if not text:
        return "unknown"
    ascii_ratio = sum(1 for c in text if ord(c) < 128) / max(1, len(text))
    return "en" if ascii_ratio > 0.9 else "unknown"


def analyze_content_rules(text: str) -> ContentRulesResult:
    flags: List[str] = []
    excerpts: List[str] = []
    artifacts: List[str] = []
    
    if not text:
        return ContentRulesResult(flags=[], excerpts=[], language="unknown", artifacts_requested=[])

    # Original pattern matching
    for name, pat in _PATTERNS:
        m = pat.search(text)
        if m:
            flags.append(name)
            start = max(0, m.start() - 60)
            end = min(len(text), m.end() + 60)
            excerpt = text[start:end].replace("\n", " ").strip()
            excerpts.append(excerpt)

    # Enhanced credential capture detection
    for pat in _CREDENTIAL_PATTERNS:
        m = pat.search(text)
        if m:
            if "credential_capture" not in flags:
                flags.append("credential_capture")
            start = max(0, m.start() - 60)
            end = min(len(text), m.end() + 60)
            excerpt = text[start:end].replace("\n", " ").strip()
            excerpts.append(excerpt)

    # Artifact extraction (what they're asking for)
    for artifact_name, pat in _ARTIFACT_PATTERNS.items():
        if pat.search(text):
            artifacts.append(artifact_name)

    # Urgency + Consequence + Action pattern (classic scam template)
    has_urgency = any(pat.search(text) for pat in _URGENCY_PATTERNS)
    has_consequence = any(pat.search(text) for pat in _CONSEQUENCE_PATTERNS)
    # Action is typically a URL, which is checked separately, but we can flag the combo
    if has_urgency and has_consequence:
        flags.append("urgency_consequence_combo")

    # poor grammar-ish heuristic: lots of exclamation marks + ALL CAPS words
    if text.count("!") >= 3:
        flags.append("excessive_exclamation")
    if re.search(r"\b[A-Z]{6,}\b", text):
        flags.append("all_caps_words")

    lang = _best_effort_language(text)
    return ContentRulesResult(
        flags=sorted(set(flags)),
        excerpts=excerpts[:10],  # Increased to capture more context
        language=lang,
        artifacts_requested=sorted(set(artifacts))
    )


