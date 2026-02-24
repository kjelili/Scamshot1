# API Keys and Configuration Guide

## 🔑 Required vs Optional Keys

### ✅ **No Keys Required for Basic Operation**
The app works **without any API keys** for basic email analysis. All core detection features work offline.

### 🚀 **Recommended Keys for Enhanced Functionality**

## 📋 API Keys Overview

### 1. **Google Safe Browsing API Key** (Highly Recommended)
**Purpose:** URL reputation checking - detects known malicious URLs  
**Impact:** Without this, URLs are marked as "unknown" instead of "safe" or "malicious"  
**Status:** Optional but highly recommended for production

**How to Get:**
1. Go to [Google Cloud Console](https://console.cloud.google.com/)
2. Create a new project or select existing
3. Enable "Safe Browsing API"
4. Create credentials (API Key)
5. Restrict the key to Safe Browsing API only (security best practice)

**Configuration:**
```bash
SCAMSHOT_SAFE_BROWSING_API_KEY=your_api_key_here
```

**Free Tier:** 10,000 requests/day (usually sufficient for most use cases)

---

### 2. **OpenAI API Key** (Optional - AI Features)
**Purpose:** AI-enhanced analysis and explanations  
**Impact:** Enables AI-powered content analysis and explanations  
**Status:** Optional - only needed if you want AI features

**How to Get:**
1. Go to [OpenAI Platform](https://platform.openai.com/)
2. Sign up or log in
3. Navigate to API Keys section
4. Create a new secret key

**Configuration:**
```bash
SCAMSHOT_AI_ENABLED=true
SCAMSHOT_AI_PROVIDER=openai
SCAMSHOT_OPENAI_API_KEY=sk-...
SCAMSHOT_OPENAI_MODEL=gpt-4o-mini  # Recommended: cheaper and fast
```

**Cost:** Pay-per-use (gpt-4o-mini is very affordable, ~$0.15 per 1M input tokens)

---

### 3. **Anthropic API Key** (Optional - AI Features)
**Purpose:** Alternative AI provider for enhanced analysis  
**Impact:** Same as OpenAI - enables AI features  
**Status:** Optional - alternative to OpenAI

**How to Get:**
1. Go to [Anthropic Console](https://console.anthropic.com/)
2. Sign up or log in
3. Navigate to API Keys
4. Create a new key

**Configuration:**
```bash
SCAMSHOT_AI_ENABLED=true
SCAMSHOT_AI_PROVIDER=anthropic
SCAMSHOT_ANTHROPIC_API_KEY=sk-ant-...
SCAMSHOT_ANTHROPIC_MODEL=claude-3-haiku-20240307  # Recommended: cost-effective
```

**Cost:** Pay-per-use (Claude 3 Haiku is very affordable)

---

### 4. **VirusTotal API Key** (Optional - Integration)
**Purpose:** VirusTotal integration for threat intelligence  
**Impact:** Only needed if using VirusTotal integration from marketplace  
**Status:** Optional - only for VirusTotal integration

**How to Get:**
1. Go to [VirusTotal](https://www.virustotal.com/)
2. Sign up for free account
3. Go to API Key section in settings
4. Copy your API key

**Free Tier:** 4 requests/minute, 500 requests/day

**Configuration:**
- Configured through Integration Marketplace UI
- Or via integration configuration endpoint

---

### 5. **AbuseIPDB API Key** (Optional - Integration)
**Purpose:** AbuseIPDB integration for IP reputation  
**Impact:** Only needed if using AbuseIPDB integration  
**Status:** Optional - only for AbuseIPDB integration

**How to Get:**
1. Go to [AbuseIPDB](https://www.abuseipdb.com/)
2. Sign up for free account
3. Navigate to API section
4. Generate API key

**Free Tier:** 1,000 requests/day

**Configuration:**
- Configured through Integration Marketplace UI

---

## 🔒 Security Configuration Keys

### API Key Authentication (Optional)
**Purpose:** Protect your API endpoints from unauthorized access  
**Status:** Recommended for production deployments

**Configuration:**
```bash
SCAMSHOT_API_KEY_REQUIRED=true
SCAMSHOT_API_KEYS=key1,key2,key3  # Comma-separated list
```

**Usage:**
- Clients must include `X-API-Key` header with requests
- Multiple keys supported (comma-separated)

---

## ⚙️ Performance & Robustness Settings

### 1. **Allowlist Domains** (Recommended)
**Purpose:** Reduce false positives for known-good domains  
**Impact:** Domains in allowlist are never flagged as suspicious

**Configuration:**
```bash
SCAMSHOT_ALLOWLIST_DOMAINS=yourcompany.com,partner.com,trusted-domain.com
```

**Use Cases:**
- Corporate domains
- Trusted partners
- Known-good senders

---

### 2. **High Sensitivity Mode** (Optional)
**Purpose:** Lower detection thresholds for stricter analysis  
**Impact:** More aggressive detection (may increase false positives)

**Configuration:**
```bash
SCAMSHOT_HIGH_SENSITIVITY_MODE=true
```

**When to Use:**
- High-security environments
- When you prefer false positives over false negatives

---

### 3. **Rate Limiting** (Recommended for Production)
**Purpose:** Prevent abuse and ensure fair usage  
**Impact:** Limits requests per IP address

**Configuration:**
```bash
SCAMSHOT_RATE_LIMIT_PER_MINUTE=60  # Default: 60 requests/minute
```

**Adjust Based On:**
- Expected traffic
- Server capacity
- Security requirements

---

### 4. **Email Size Limits** (Recommended)
**Purpose:** Prevent DoS attacks via large email uploads  
**Impact:** Rejects emails larger than specified size

**Configuration:**
```bash
SCAMSHOT_MAX_EMAIL_SIZE_MB=10.0  # Default: 10 MB
```

---

### 5. **CORS Configuration** (For Web Interface)
**Purpose:** Control which domains can access your API  
**Impact:** Security for web interface

**Configuration:**
```bash
SCAMSHOT_ENABLE_CORS=true  # Default: true
SCAMSHOT_ALLOWED_ORIGINS=https://yourdomain.com,https://app.yourdomain.com
# Or use * for all origins (not recommended for production)
```

---

## 📊 Complete .env Example

```bash
# ============================================
# SCAMSHOT CONFIGURATION
# ============================================

# ===== URL REPUTATION (Highly Recommended) =====
SCAMSHOT_SAFE_BROWSING_API_KEY=your_google_safe_browsing_key_here

# ===== AI FEATURES (Optional) =====
SCAMSHOT_AI_ENABLED=false
SCAMSHOT_AI_PROVIDER=openai  # or "anthropic"
SCAMSHOT_AI_ENHANCED_ANALYSIS=false
SCAMSHOT_AI_EXPLANATIONS=false

# OpenAI (if using OpenAI)
SCAMSHOT_OPENAI_API_KEY=sk-...
SCAMSHOT_OPENAI_MODEL=gpt-4o-mini

# Anthropic (if using Anthropic)
SCAMSHOT_ANTHROPIC_API_KEY=sk-ant-...
SCAMSHOT_ANTHROPIC_MODEL=claude-3-haiku-20240307

# ===== SECURITY SETTINGS =====
SCAMSHOT_API_KEY_REQUIRED=false  # Set to true for production
SCAMSHOT_API_KEYS=your_api_key_1,your_api_key_2
SCAMSHOT_RATE_LIMIT_PER_MINUTE=60
SCAMSHOT_MAX_EMAIL_SIZE_MB=10.0

# ===== CORS (For Web Interface) =====
SCAMSHOT_ENABLE_CORS=true
SCAMSHOT_ALLOWED_ORIGINS=*

# ===== DOMAIN ALLOWLIST (Recommended) =====
SCAMSHOT_ALLOWLIST_DOMAINS=yourcompany.com,partner.com

# ===== SENSITIVITY =====
SCAMSHOT_HIGH_SENSITIVITY_MODE=false

# ===== DNS SETTINGS =====
SCAMSHOT_DNS_TIMEOUT_SECONDS=3.0
```

---

## 🎯 Recommended Setup by Use Case

### **Development/Testing**
```bash
# Minimal setup - works without any keys
# (No .env file needed, or just basic settings)
```

### **Production - Basic**
```bash
SCAMSHOT_SAFE_BROWSING_API_KEY=your_key
SCAMSHOT_ALLOWLIST_DOMAINS=yourcompany.com
SCAMSHOT_API_KEY_REQUIRED=true
SCAMSHOT_API_KEYS=your_secure_api_key
SCAMSHOT_RATE_LIMIT_PER_MINUTE=60
SCAMSHOT_MAX_EMAIL_SIZE_MB=10.0
```

### **Production - Enhanced**
```bash
# Everything from "Basic" plus:
SCAMSHOT_AI_ENABLED=true
SCAMSHOT_AI_PROVIDER=openai
SCAMSHOT_OPENAI_API_KEY=sk-...
SCAMSHOT_AI_ENHANCED_ANALYSIS=true
SCAMSHOT_AI_EXPLANATIONS=true
```

### **High Security Environment**
```bash
# Everything from "Enhanced" plus:
SCAMSHOT_HIGH_SENSITIVITY_MODE=true
SCAMSHOT_RATE_LIMIT_PER_MINUTE=30  # Stricter rate limiting
SCAMSHOT_ALLOWED_ORIGINS=https://yourdomain.com  # Specific origins only
```

---

## 🔍 What Works Without Keys?

### ✅ **Fully Functional Without Any Keys:**
- Email parsing and analysis
- URL extraction and structure analysis
- Header authentication (SPF, DKIM, DMARC)
- Domain analysis (typosquatting, suspicious TLDs)
- Content analysis (phishing patterns, social engineering)
- HTML structure analysis (hidden text, scripts, obfuscation)
- Attachment analysis
- Image/QR code detection
- BEC detection
- Crypto scam detection
- Campaign fingerprinting
- Multi-language detection
- All Phase 1, 2, 3 features

### ⚠️ **Limited Without Safe Browsing Key:**
- URL reputation checks return "unknown" instead of "safe"/"malicious"
- Still works, but less accurate URL classification

### ❌ **Disabled Without AI Keys:**
- AI-enhanced content analysis
- AI-generated explanations
- AI-powered threat insights

---

## 💡 Best Practices

1. **Start Simple:** Begin without keys, add as needed
2. **Safe Browsing First:** Most impactful single key to add
3. **Secure Your Keys:** 
   - Never commit `.env` files to git
   - Use environment variables in production
   - Restrict API keys to specific services/IPs
4. **Monitor Usage:** Track API usage to avoid unexpected costs
5. **Use Allowlists:** Reduce false positives for known-good domains
6. **Enable Rate Limiting:** Protect against abuse

---

## 🚨 Security Recommendations

1. **Production Deployment:**
   - ✅ Enable `SCAMSHOT_API_KEY_REQUIRED=true`
   - ✅ Set strong API keys
   - ✅ Configure CORS with specific origins
   - ✅ Set appropriate rate limits
   - ✅ Configure email size limits

2. **API Key Security:**
   - ✅ Rotate keys regularly
   - ✅ Use different keys for different environments
   - ✅ Monitor for unauthorized usage
   - ✅ Restrict keys to specific services (where supported)

3. **Environment Variables:**
   - ✅ Use `.env` file for development
   - ✅ Use environment variables or secrets manager for production
   - ✅ Never hardcode keys in source code

---

## 📝 Summary

**Minimum for Production:**
- ✅ Google Safe Browsing API Key (highly recommended)
- ✅ API Key Authentication (recommended)
- ✅ Allowlist Domains (recommended)
- ✅ Rate Limiting (recommended)

**For Enhanced Features:**
- ✅ OpenAI or Anthropic API Key (optional)
- ✅ VirusTotal/AbuseIPDB (only if using integrations)

**The app works great without any keys, but adding Safe Browsing significantly improves URL reputation accuracy!**
