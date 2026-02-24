# How ScamShot Determines an Email is Suspicious

## 🔍 Analysis Process

ScamShot uses a **multi-layered analysis approach** to determine if an email is suspicious. Here's how it works:

## 📊 Analysis Layers

### 1. **URL Analysis** (Primary Detection Method)

The system analyzes all URLs found in the email using multiple checks:

#### A. **Malformed Mailto Detection**
- **Pattern**: `https://mail%20to:%20jelili.kazeem@northumbria.ac.uk`
- **Detection**: The system checks for malformed `mailto:` links
- **Patterns Detected**:
  - `mail%20to:` (mailto: with space encoding)
  - `mail%20to%3a` (mailto: with space and colon encoding)
  - `mail to:` (mailto: with space)
- **Result**: If detected, marked as **SAFE** (just a broken email link, not a threat)

#### B. **@ Symbol in HTTP URLs** (Suspicious Indicator)
- **Pattern**: `https://...@domain.com`
- **Why Suspicious**: The `@` symbol in HTTP/HTTPS URLs is used for credential masking
- **Example**: `https://user:pass@evil.com` hides the real destination
- **Score Impact**: +0.25 suspicion score
- **Risk**: Can hide the actual destination domain

#### C. **URL Obfuscation Detection**
- **Excessive URL Encoding**: `%20`, `%3a`, etc. (like in your example)
- **Score Impact**: +0.15 suspicion score if ≥10 encoded characters
- **Why**: Legitimate URLs rarely need heavy encoding

#### D. **Domain Analysis**
- **Unknown Domain**: Domain not in known legitimate list
- **Suspicious TLD**: `.tk`, `.ml`, `.ga`, `.cf`, `.gq` (free domains often used for phishing)
- **Newly Registered**: Domain registered recently
- **IP Address**: Using IP instead of domain name

### 2. **Header Authentication**
- **SPF**: Sender Policy Framework check
- **DKIM**: DomainKeys Identified Mail check
- **DMARC**: Domain-based Message Authentication check
- **Domain Mismatch**: From domain differs from Return-Path

### 3. **Content Analysis**
- **Phishing Templates**: Matches against known phishing email templates
- **Urgency Language**: "Urgent", "Act Now", "Immediate Action Required"
- **Authority Impersonation**: Pretending to be from trusted organizations
- **Grammar Errors**: Poor grammar often indicates phishing

### 4. **BEC Detection**
- **Executive Impersonation**: Sender name contains executive titles
- **Payment Requests**: Requests for wire transfers or payments
- **Account Changes**: Requests to change bank/account details

### 5. **Crypto Scam Detection**
- **Crypto Keywords**: Mentions of cryptocurrency, wallets, airdrops
- **Wallet Addresses**: Cryptocurrency wallet addresses in email
- **Investment Scams**: Promises of high returns

### 6. **Multi-Language Phishing**
- **Language Mismatch**: Email language doesn't match sender's claimed origin
- **Mixed Languages**: Subject in one language, body in another

## 🎯 For Your Specific URL

**URL**: `https://mail%20to:%20jelili.kazeem@northumbria.ac.uk`

### Why It Might Be Flagged as Suspicious:

1. **@ Symbol in HTTP URL** (+0.25 suspicion)
   - The `@` in an HTTPS URL is suspicious
   - Used for credential masking: `https://user:pass@domain.com`
   - Can hide the real destination

2. **Excessive URL Encoding** (+0.15 suspicion)
   - `%20` appears multiple times (space encoding)
   - Legitimate URLs rarely need this much encoding
   - Total: 4 encoded characters (may not trigger threshold of 10)

3. **Malformed Pattern**
   - Starts with `https://` but contains `mail%20to:`
   - This is a malformed mailto link disguised as HTTP
   - Could be an attempt to obfuscate

4. **Domain Check**
   - `northumbria.ac.uk` is an educational domain (`.ac.uk`)
   - Educational domains are generally trusted
   - However, the malformed URL pattern is still suspicious

### Current Detection Logic:

The system has a function `_is_malformed_mailto()` that checks for:
- `mail%20to:`
- `mail%20to%3a`
- `mail to:`

**However**, this function may not catch your URL because:
- It starts with `https://` (not `mailto:`)
- The pattern matching might not catch it in HTTP URLs

## 🔧 Potential Improvement

The system should be updated to:
1. **Detect malformed mailto patterns even in HTTP URLs**
2. **Recognize that `https://mail%20to:` is a malformed mailto, not a real HTTP link**
3. **Mark it as safe** (just a broken email link) rather than suspicious

## 📝 Summary

**Your URL is likely flagged as suspicious because:**
- ✅ Contains `@` symbol in HTTP URL (credential masking indicator)
- ✅ Has excessive URL encoding (`%20`)
- ✅ Malformed pattern (mailto disguised as HTTP)
- ✅ Pattern doesn't match normal URL structure

**However**, it should probably be treated as **SAFE** because:
- It's clearly a malformed email link, not a malicious URL
- The domain (`northumbria.ac.uk`) is legitimate
- It's a common Outlook email formatting issue

---

**Would you like me to improve the detection to better handle this case?**
