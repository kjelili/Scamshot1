"""
Cryptocurrency and Wallet Scam Detection Module.

Detects crypto-related scams including:
- Wallet address extraction (BTC, ETH, SOL, etc.)
- Investment/doubling scams
- Fake airdrops
- Wallet verification phishing
- Pump and dump schemes
- Romance crypto scams
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass
class CryptoWallet:
    """Detected cryptocurrency wallet."""
    currency: str
    address: str
    is_valid_format: bool = True


@dataclass
class CryptoScamResult:
    """Results from cryptocurrency scam detection."""
    crypto_mentioned: bool = False
    wallets_found: List[CryptoWallet] = field(default_factory=list)
    scam_type: Optional[str] = None  # investment_scam, airdrop_scam, wallet_phishing, etc.
    is_crypto_scam_likely: bool = False
    confidence_score: int = 0
    investment_scam_detected: bool = False
    airdrop_scam_detected: bool = False
    wallet_phishing_detected: bool = False
    giveaway_scam_detected: bool = False
    romance_scam_detected: bool = False
    flags: List[str] = field(default_factory=list)
    risk_score: int = 0


# Cryptocurrency wallet address patterns
_WALLET_PATTERNS: Dict[str, str] = {
    # Bitcoin (Legacy, SegWit, Native SegWit, Taproot)
    "bitcoin_legacy": r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b",
    "bitcoin_segwit": r"\b3[a-km-zA-HJ-NP-Z1-9]{25,34}\b",
    "bitcoin_native_segwit": r"\bbc1[a-z0-9]{39,59}\b",
    "bitcoin_taproot": r"\bbc1p[a-z0-9]{58}\b",
    
    # Ethereum and EVM chains (ETH, BSC, Polygon, etc.)
    "ethereum": r"\b0x[a-fA-F0-9]{40}\b",
    
    # Solana
    "solana": r"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b",
    
    # Litecoin
    "litecoin_legacy": r"\b[LM][a-km-zA-HJ-NP-Z1-9]{26,33}\b",
    "litecoin_segwit": r"\bltc1[a-z0-9]{39,59}\b",
    
    # Ripple/XRP
    "ripple": r"\br[0-9a-zA-Z]{24,34}\b",
    
    # Dogecoin
    "dogecoin": r"\bD[5-9A-HJ-NP-U][1-9A-HJ-NP-Za-km-z]{32}\b",
    
    # Monero
    "monero": r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b",
    
    # Tron
    "tron": r"\bT[A-Za-z1-9]{33}\b",
    
    # Cardano
    "cardano": r"\baddr1[a-z0-9]{98}\b",
}

# Crypto-related keywords
_CRYPTO_KEYWORDS = {
    "bitcoin", "btc", "ethereum", "eth", "crypto", "cryptocurrency",
    "blockchain", "wallet", "coinbase", "binance", "kraken", "metamask",
    "trust wallet", "ledger", "trezor", "defi", "nft", "token",
    "mining", "staking", "yield", "airdrop", "ico", "ido",
    "solana", "sol", "cardano", "ada", "dogecoin", "doge",
    "shiba", "usdt", "tether", "usdc", "bnb", "xrp", "ripple",
    "litecoin", "ltc", "polkadot", "dot", "avalanche", "avax",
    "polygon", "matic", "uniswap", "pancakeswap", "opensea",
}

# Investment/doubling scam patterns
_INVESTMENT_SCAM_PATTERNS = [
    r"(double|triple|10x|100x)\s*(your\s*)?(bitcoin|btc|eth|ethereum|crypto|investment)",
    r"(guaranteed|instant|quick)\s*(returns?|profits?|gains?|roi)",
    r"(invest|send)\s*(\$?\d+|\d+\s*(btc|eth|bitcoin|ethereum))\s*(and\s*)?(get|receive|earn)\s*(\$?\d+|\d+x)",
    r"(minimum|min)\s*(investment|deposit)\s*(of\s*)?\$?\d+",
    r"(daily|weekly|monthly)\s*(returns?|profits?|earnings?)\s*(of\s*)?\d+%",
    r"(risk\s*free|no\s*risk)\s*(investment|returns?|profits?)",
    r"(passive\s*income|make\s*money\s*while\s*you\s*sleep)",
    r"(trading\s*bot|auto\s*trader|automated\s*trading)\s*(software|system|platform)?",
    r"(secret|exclusive)\s*(trading\s*)?(method|strategy|system|technique)",
    r"(limited\s*time|act\s*now|hurry)\s*(offer|opportunity|chance)",
]

# Airdrop scam patterns
_AIRDROP_SCAM_PATTERNS = [
    r"(free|claim)\s*(your\s*)?(airdrop|tokens?|coins?|crypto|nft)",
    r"(airdrop|giveaway)\s*(claim|alert|notification|opportunity)",
    r"(connect|verify)\s*(your\s*)?(wallet|metamask)\s*(to\s*)?(claim|receive)",
    r"(eligible|selected|chosen)\s*(for\s*)?(an?\s*)?(airdrop|free\s*tokens?)",
    r"(unclaimed|pending)\s*(airdrop|tokens?|rewards?)",
    r"(whitelist|pre-?sale|early\s*access)\s*(spot|opportunity|chance)",
    r"(mint|claim)\s*(your\s*)?(free\s*)?(nft|tokens?)",
]

# Wallet verification/phishing patterns
_WALLET_PHISHING_PATTERNS = [
    r"(verify|validate|confirm|sync|update|restore)\s*(your\s*)?(wallet|account|metamask)",
    r"(wallet|account)\s*(verification|validation|confirmation|synchronization)\s*(required|needed)",
    r"(enter|provide|submit)\s*(your\s*)?(seed\s*phrase|private\s*key|recovery\s*phrase|secret\s*phrase)",
    r"(seed\s*phrase|private\s*key|recovery\s*phrase|secret\s*phrase)\s*(required|needed|verification)",
    r"(wallet\s*)?(suspended|locked|restricted|limited)\s*(due\s*to|because|for)",
    r"(unauthorized|suspicious)\s*(activity|access|transaction)\s*(detected|found)",
    r"(dapp|decentralized\s*app)\s*(connection|approval)\s*(required|needed)",
    r"(connect\s*wallet|wallet\s*connect)\s*(to\s*)?(verify|claim|receive)",
]

# Giveaway scam patterns
_GIVEAWAY_SCAM_PATTERNS = [
    r"(elon\s*musk|vitalik|cz|satoshi|celebrities?)\s*(is\s*)?(giving\s*away|giveaway)",
    r"(giving\s*away|giveaway)\s*\d+\s*(btc|eth|bitcoin|ethereum|crypto)",
    r"(send|transfer)\s*\d*\.?\d*\s*(btc|eth)\s*(and\s*)?(receive|get)\s*\d+x?\s*(back|more)",
    r"(first\s*\d+|next\s*\d+)\s*(participants?|people|users?)\s*(will\s*)?(get|receive|win)",
    r"(live\s*)?(crypto\s*)?(giveaway|airdrop)\s*(event|stream|now)",
    r"(promotional|promo)\s*(giveaway|event|campaign)",
]

# Romance/pig butchering scam patterns
_ROMANCE_SCAM_PATTERNS = [
    r"(my\s*)?(trading|investment)\s*(mentor|teacher|friend|partner)\s*(showed|taught|helped)",
    r"(i'?ve\s*been|started)\s*(making|earning)\s*(money|profits?)\s*(with|from|through)\s*(crypto|trading)",
    r"(learn|teach)\s*(you\s*)?(how\s*to\s*)?(trade|invest|make\s*money)",
    r"(special|exclusive|private)\s*(trading|investment)\s*(group|platform|opportunity)",
    r"(my\s*)?(uncle|aunt|friend|cousin)\s*(works?\s*(at|for)|knows?\s*someone\s*at)\s*(binance|coinbase|crypto)",
]


def _extract_wallets(content: str) -> List[CryptoWallet]:
    """Extract cryptocurrency wallet addresses from content."""
    wallets = []
    seen_addresses = set()
    
    for currency, pattern in _WALLET_PATTERNS.items():
        matches = re.findall(pattern, content, re.IGNORECASE)
        for addr in matches:
            if addr not in seen_addresses:
                seen_addresses.add(addr)
                # Simplify currency name
                base_currency = currency.split("_")[0]
                wallets.append(CryptoWallet(
                    currency=base_currency,
                    address=addr,
                    is_valid_format=True
                ))
    
    return wallets


def _has_crypto_keywords(content: str) -> bool:
    """Check if content contains cryptocurrency-related keywords."""
    content_lower = content.lower()
    return any(keyword in content_lower for keyword in _CRYPTO_KEYWORDS)


def _count_pattern_matches(content: str, patterns: List[str]) -> int:
    """Count how many patterns match in the content."""
    count = 0
    content_lower = content.lower()
    for pattern in patterns:
        if re.search(pattern, content_lower, re.IGNORECASE):
            count += 1
    return count


def analyze_crypto_scam(
    subject: str,
    body: str,
    urls: Optional[List[str]] = None,
) -> CryptoScamResult:
    """
    Analyze email for cryptocurrency scam indicators.
    
    Args:
        subject: Email subject line
        body: Email body text
        urls: List of URLs found in the email
        
    Returns:
        CryptoScamResult with detection findings
    """
    result = CryptoScamResult()
    
    # Combine subject and body for analysis
    full_content = f"{subject} {body}"
    
    # Check for crypto keywords
    result.crypto_mentioned = _has_crypto_keywords(full_content)
    
    # Extract wallet addresses
    result.wallets_found = _extract_wallets(full_content)
    if result.wallets_found:
        wallet_summary = ", ".join([f"{w.currency}: {w.address[:12]}..." for w in result.wallets_found[:3]])
        result.flags.append(f"Cryptocurrency wallet addresses found: {wallet_summary}")
    
    # Check for investment scam patterns
    investment_matches = _count_pattern_matches(full_content, _INVESTMENT_SCAM_PATTERNS)
    if investment_matches > 0:
        result.investment_scam_detected = True
        result.flags.append(f"Investment scam patterns detected ({investment_matches} matches)")
    
    # Check for airdrop scam patterns
    airdrop_matches = _count_pattern_matches(full_content, _AIRDROP_SCAM_PATTERNS)
    if airdrop_matches > 0:
        result.airdrop_scam_detected = True
        result.flags.append(f"Airdrop scam patterns detected ({airdrop_matches} matches)")
    
    # Check for wallet phishing patterns
    phishing_matches = _count_pattern_matches(full_content, _WALLET_PHISHING_PATTERNS)
    if phishing_matches > 0:
        result.wallet_phishing_detected = True
        result.flags.append(f"Wallet phishing patterns detected ({phishing_matches} matches)")
    
    # Check for giveaway scam patterns
    giveaway_matches = _count_pattern_matches(full_content, _GIVEAWAY_SCAM_PATTERNS)
    if giveaway_matches > 0:
        result.giveaway_scam_detected = True
        result.flags.append(f"Crypto giveaway scam patterns detected ({giveaway_matches} matches)")
    
    # Check for romance/pig butchering patterns
    romance_matches = _count_pattern_matches(full_content, _ROMANCE_SCAM_PATTERNS)
    if romance_matches > 0:
        result.romance_scam_detected = True
        result.flags.append(f"Romance/pig butchering scam patterns detected ({romance_matches} matches)")
    
    # Check URLs for crypto-related phishing indicators
    if urls:
        crypto_url_keywords = ["metamask", "wallet", "connect", "claim", "airdrop", "verify", "sync"]
        for url in urls:
            url_lower = url.lower()
            for keyword in crypto_url_keywords:
                if keyword in url_lower:
                    result.flags.append(f"Suspicious crypto-related URL: {url[:50]}...")
                    break
    
    # Calculate confidence score
    confidence = 0
    
    if result.crypto_mentioned:
        confidence += 10
    if result.wallets_found:
        confidence += 20
    if result.investment_scam_detected:
        confidence += 30
    if result.airdrop_scam_detected:
        confidence += 25
    if result.wallet_phishing_detected:
        confidence += 35
    if result.giveaway_scam_detected:
        confidence += 30
    if result.romance_scam_detected:
        confidence += 25
    
    result.confidence_score = min(confidence, 100)
    
    # Determine if this is likely a crypto scam
    if result.confidence_score >= 35:
        result.is_crypto_scam_likely = True
        
        # Determine scam type
        if result.wallet_phishing_detected:
            result.scam_type = "wallet_phishing"
        elif result.giveaway_scam_detected:
            result.scam_type = "giveaway_scam"
        elif result.investment_scam_detected:
            result.scam_type = "investment_scam"
        elif result.airdrop_scam_detected:
            result.scam_type = "airdrop_scam"
        elif result.romance_scam_detected:
            result.scam_type = "romance_crypto_scam"
        else:
            result.scam_type = "general_crypto_scam"
    
    # Calculate risk score
    risk = 0
    if result.is_crypto_scam_likely:
        risk += 25
    if result.wallet_phishing_detected:
        risk += 25
    if result.wallets_found and result.investment_scam_detected:
        risk += 20  # Asking to send to specific wallet
    if result.giveaway_scam_detected:
        risk += 20
    if "seed phrase" in full_content.lower() or "private key" in full_content.lower():
        risk += 30  # Extremely dangerous - requesting keys
        result.flags.append("⚠️ CRITICAL: Request for seed phrase or private key detected!")
    
    result.risk_score = min(risk, 100)
    
    return result

