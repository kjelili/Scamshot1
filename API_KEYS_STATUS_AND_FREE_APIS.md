# 🔑 API Keys Status Review & Free API Recommendations

## 📊 Current API Key Status

### How to Check Your API Keys

Run this command to check which API keys are configured:
```bash
python check_api_keys.py
```

Or visit: `http://localhost:8000/api/status`

---

## ✅ Currently Implemented API Integrations

### 1. **OpenAI API** (Optional - Paid)
**Status:** ✅ Implemented  
**Location:** `scamshot/core/ai_analysis.py`  
**Configuration:** `SCAMSHOT_OPENAI_API_KEY`  
**Free Tier:** No free tier (pay-per-use)  
**Cost:** ~$0.15 per 1M input tokens (gpt-4o-mini)  
**Usage:** AI-powered analysis, explanations, enhanced content analysis

**Check if Active:**
- Visit `/api/status` endpoint
- Look for `"openai": {"configured": true, "enabled": true}`

---

### 2. **VirusTotal API** (Optional - Free Tier Available)
**Status:** ✅ Implemented  
**Location:** `core/signals/threat_intel.py`  
**Configuration:** `SCAMSHOT_VIRUSTOTAL_API_KEY`  
**Free Tier:** ✅ **4 requests/minute, 500 requests/day**  
**Usage:** URL reputation checking, malware detection, phishing detection

**How to Get Free Key:**
1. Go to [VirusTotal](https://www.virustotal.com/)
2. Sign up for free account
3. Go to API Key section in settings
4. Copy your API key

**Check if Active:**
- Visit `/api/status` endpoint
- Look for `"virustotal": {"configured": true}`

---

### 3. **AbuseIPDB API** (Optional - Free Tier Available)
**Status:** ✅ Implemented  
**Location:** `core/signals/threat_intel.py`  
**Configuration:** `SCAMSHOT_ABUSEIPDB_API_KEY`  
**Free Tier:** ✅ **1,000 requests/day**  
**Usage:** IP reputation checking, abuse confidence scoring

**How to Get Free Key:**
1. Go to [AbuseIPDB](https://www.abuseipdb.com/)
2. Sign up for free account
3. Navigate to API section
4. Generate API key

**Check if Active:**
- Visit `/api/status` endpoint
- Look for `"abuseipdb": {"configured": true}`

---

### 4. **Google Safe Browsing API** (Optional - Free Tier Available)
**Status:** ✅ Implemented  
**Location:** `core/signals/threat_intel.py`  
**Configuration:** `SCAMSHOT_SAFE_BROWSING_API_KEY`  
**Free Tier:** ✅ **10,000 requests/day**  
**Usage:** URL reputation checking (alternative to VirusTotal)

**How to Get Free Key:**
1. Go to [Google Cloud Console](https://console.cloud.google.com/)
2. Create a new project or select existing
3. Enable "Safe Browsing API"
4. Create credentials (API Key)
5. Restrict the key to Safe Browsing API only

**Check if Active:**
- Visit `/api/status` endpoint
- Look for `"safe_browsing": {"configured": true}`

---

### 5. **URLhaus API** (Already Active - FREE, No Key Required) ✅
**Status:** ✅ **Already Active - No API Key Needed!**  
**Location:** `core/signals/threat_intel.py`  
**API:** `https://urlhaus-api.abuse.ch/v1/url/`  
**Free Tier:** ✅ **Unlimited (no key required)**  
**Usage:** URL malware detection, threat intelligence

**This is already working!** No configuration needed.

---

### 6. **PhishTank Heuristics** (Already Active - FREE, No Key Required) ✅
**Status:** ✅ **Already Active - No API Key Needed!**  
**Location:** `core/signals/threat_intel.py`  
**Method:** Heuristic checking (no API key required)  
**Free Tier:** ✅ **Unlimited**  
**Usage:** Phishing URL detection

**This is already working!** No configuration needed.

---

### 7. **OpenPhish Heuristics** (Already Active - FREE, No Key Required) ✅
**Status:** ✅ **Already Active - No API Key Needed!**  
**Location:** `core/signals/threat_intel.py`  
**Method:** Heuristic checking (no API key required)  
**Free Tier:** ✅ **Unlimited**  
**Usage:** Phishing URL detection

**This is already working!** No configuration needed.

---

## 🆕 Recommended FREE APIs to Add

### 1. **IPWhois API** (FREE - No Key Required) ⭐⭐⭐⭐⭐
**Purpose:** IP geolocation, ASN information, ISP details  
**Free Tier:** ✅ **10,000 requests/month** (no key required)  
**API:** `https://ipwhois.app/json/{ip}`  
**Benefits:**
- IP geolocation (country, city, region)
- ISP information
- ASN details
- Timezone information
- Helps identify suspicious IP locations

**Implementation Priority:** High  
**Complexity:** Low (simple HTTP GET request)

---

### 2. **IPAPI.co** (FREE - No Key Required) ⭐⭐⭐⭐
**Purpose:** IP geolocation and threat intelligence  
**Free Tier:** ✅ **1,000 requests/day** (no key required)  
**API:** `https://ipapi.co/{ip}/json/`  
**Benefits:**
- IP geolocation
- ISP information
- Proxy/VPN detection
- Mobile carrier detection
- Connection type (residential, business, hosting)

**Implementation Priority:** High  
**Complexity:** Low

---

### 3. **Shodan API** (FREE Tier Available) ⭐⭐⭐⭐
**Purpose:** Internet-connected device intelligence  
**Free Tier:** ✅ **100 API credits/month**  
**API Key Required:** Yes (free signup)  
**Benefits:**
- IP reputation
- Open ports detection
- Service identification
- Vulnerability information
- Historical data

**How to Get:**
1. Go to [Shodan](https://www.shodan.io/)
2. Sign up for free account
3. Get API key from account settings

**Implementation Priority:** Medium  
**Complexity:** Medium

---

### 4. **IPQualityScore API** (FREE Tier Available) ⭐⭐⭐⭐
**Purpose:** IP reputation, email validation, URL safety  
**Free Tier:** ✅ **5,000 requests/month**  
**API Key Required:** Yes (free signup)  
**Benefits:**
- IP reputation scoring
- Email validation
- URL safety checks
- Proxy/VPN detection
- Fraud score

**How to Get:**
1. Go to [IPQualityScore](https://www.ipqualityscore.com/)
2. Sign up for free account
3. Get API key from dashboard

**Implementation Priority:** Medium  
**Complexity:** Low

---

### 5. **Have I Been Pwned API** (FREE - No Key Required) ⭐⭐⭐⭐⭐
**Purpose:** Check if email addresses have been in data breaches  
**Free Tier:** ✅ **Unlimited** (rate limited: 1 request per 1.5 seconds)  
**API:** `https://api.pwnedpasswords.com/range/{hash}`  
**Benefits:**
- Email breach detection
- Password breach checking
- Domain breach checking
- Helps identify compromised accounts

**Implementation Priority:** High  
**Complexity:** Low (uses k-anonymity model)

---

### 6. **PhishTank API** (FREE - No Key Required) ⭐⭐⭐⭐
**Purpose:** Phishing URL database  
**Free Tier:** ✅ **Unlimited** (rate limited)  
**API:** `http://checkurl.phishtank.com/checkurl/`  
**Benefits:**
- Real-time phishing URL checking
- Community-driven database
- Historical phishing data

**Note:** Currently using heuristics, but direct API would be more accurate.

**Implementation Priority:** Medium  
**Complexity:** Low

---

### 7. **URLScan.io API** (FREE Tier Available) ⭐⭐⭐⭐
**Purpose:** URL scanning and analysis  
**Free Tier:** ✅ **100 scans/day**  
**API Key Required:** Yes (free signup)  
**Benefits:**
- URL screenshot
- Page content analysis
- JavaScript analysis
- Network requests
- Screenshot of malicious pages

**How to Get:**
1. Go to [URLScan.io](https://urlscan.io/)
2. Sign up for free account
3. Get API key from settings

**Implementation Priority:** Medium  
**Complexity:** Medium (async scanning)

---

### 8. **DNS Checker APIs** (FREE - Multiple Options) ⭐⭐⭐
**Purpose:** DNS record validation, MX record checking  
**Free Tier:** ✅ Various (some no key required)  
**APIs:**
- `https://dns.google/resolve?name={domain}&type=MX`
- `https://cloudflare-dns.com/dns-query?name={domain}&type=MX`

**Benefits:**
- MX record validation
- SPF record checking
- DNS reputation
- Domain age verification

**Implementation Priority:** Low (already have DNS checking)  
**Complexity:** Low

---

### 9. **EmailRep.io API** (FREE Tier Available) ⭐⭐⭐⭐⭐
**Purpose:** Email reputation and validation  
**Free Tier:** ✅ **10,000 requests/month**  
**API Key Required:** Yes (free signup)  
**Benefits:**
- Email reputation scoring
- Disposable email detection
- Domain reputation
- Blacklist checking
- Social media presence

**How to Get:**
1. Go to [EmailRep.io](https://emailrep.io/)
2. Sign up for free account
3. Get API key

**Implementation Priority:** High  
**Complexity:** Low

---

### 10. **Hunter.io API** (FREE Tier Available) ⭐⭐⭐
**Purpose:** Email verification and finder  
**Free Tier:** ✅ **25 requests/month**  
**API Key Required:** Yes (free signup)  
**Benefits:**
- Email verification
- Email finder
- Domain search
- Email deliverability

**Implementation Priority:** Low (limited free tier)  
**Complexity:** Low

---

## 📊 Summary: Current Status

### ✅ Already Active (No Configuration Needed)
1. **URLhaus** - URL malware detection ✅
2. **PhishTank Heuristics** - Phishing detection ✅
3. **OpenPhish Heuristics** - Phishing detection ✅

### ⚙️ Configured but Need API Keys
1. **OpenAI** - AI analysis (paid)
2. **VirusTotal** - URL reputation (free tier available)
3. **AbuseIPDB** - IP reputation (free tier available)
4. **Google Safe Browsing** - URL reputation (free tier available)

### 🆕 Recommended to Add (All Free)
1. **IPWhois** - IP geolocation (no key) ⭐⭐⭐⭐⭐
2. **Have I Been Pwned** - Email breach checking (no key) ⭐⭐⭐⭐⭐
3. **EmailRep.io** - Email reputation (free key) ⭐⭐⭐⭐⭐
4. **IPAPI.co** - IP geolocation (no key) ⭐⭐⭐⭐
5. **URLScan.io** - URL scanning (free key) ⭐⭐⭐⭐

---

## 🚀 Quick Wins (No API Keys Required)

These can be added immediately without any API keys:

1. **IPWhois API** - IP geolocation
2. **IPAPI.co** - IP geolocation + proxy detection
3. **Have I Been Pwned** - Email breach checking
4. **PhishTank API** - Direct phishing URL checking (better than heuristics)

---

## 💡 Implementation Priority

### High Priority (Add First)
1. **IPWhois/IPAPI.co** - IP geolocation (no keys needed)
2. **Have I Been Pwned** - Email breach detection (no key needed)
3. **EmailRep.io** - Email reputation (free key)

### Medium Priority
4. **URLScan.io** - URL scanning (free key)
5. **Shodan** - IP intelligence (free key)
6. **IPQualityScore** - IP reputation (free key)

### Low Priority
7. **Hunter.io** - Email verification (limited free tier)
8. **DNS Checker APIs** - Already have DNS checking

---

## 🔧 How to Verify API Keys Are Working

### Method 1: Check Configuration
```bash
python check_api_keys.py
```

### Method 2: API Status Endpoint
```bash
curl http://localhost:8000/api/status
```

### Method 3: Test Integration
```bash
python test_ai_integration.py
```

### Method 4: Health Check
```bash
curl http://localhost:8000/health
```
Check the `external_apis` section in the response.

---

## 📝 Next Steps

1. **Get Free API Keys:**
   - VirusTotal (500 requests/day)
   - AbuseIPDB (1,000 requests/day)
   - Google Safe Browsing (10,000 requests/day)
   - EmailRep.io (10,000 requests/month)
   - URLScan.io (100 scans/day)

2. **Add Free APIs (No Keys):**
   - IPWhois API
   - IPAPI.co
   - Have I Been Pwned

3. **Test Current Integrations:**
   - Run `python check_api_keys.py`
   - Check `/api/status` endpoint
   - Test with real email analysis

---

## ✅ Current Robustness Level

**Without API Keys:**
- ✅ Basic email analysis works
- ✅ URLhaus malware detection (free, no key)
- ✅ PhishTank/OpenPhish heuristics (free, no key)
- ❌ No AI analysis
- ❌ Limited URL reputation
- ❌ No IP reputation

**With Free API Keys:**
- ✅ All basic features
- ✅ VirusTotal URL reputation (500/day)
- ✅ AbuseIPDB IP reputation (1,000/day)
- ✅ Google Safe Browsing (10,000/day)
- ✅ AI analysis (if OpenAI key added)

**With Recommended Free APIs Added:**
- ✅ All above features
- ✅ IP geolocation
- ✅ Email breach detection
- ✅ Email reputation
- ✅ Enhanced threat intelligence

---

**Status:** Review your current API keys and consider adding the recommended free APIs for enhanced robustness! 🚀
