# 🔑 Where to Paste Your API Keys

## 📍 Location: Create a `.env` file in the project root

**File Path:** `C:\Users\DeLL\Desktop\Ready to deploy\Scamshot1\.env`

## 📝 Step-by-Step Instructions

### Step 1: Create the `.env` file

1. Navigate to: `C:\Users\DeLL\Desktop\Ready to deploy\Scamshot1\`
2. Create a new file named `.env` (note the dot at the beginning)
3. Copy and paste the template below, then replace with your actual keys

### Step 2: Add Your API Keys

Open the `.env` file and paste this template, then replace the placeholder values:

```bash
# ============================================
# AI INTEGRATION (OpenAI)
# ============================================
SCAMSHOT_AI_ENABLED=true
SCAMSHOT_AI_PROVIDER=openai
SCAMSHOT_AI_ENHANCED_ANALYSIS=true
SCAMSHOT_AI_EXPLANATIONS=true
SCAMSHOT_OPENAI_API_KEY=paste_your_openai_key_here
SCAMSHOT_OPENAI_MODEL=gpt-4o-mini

# ============================================
# THREAT INTELLIGENCE (VirusTotal & AbuseIPDB)
# ============================================
SCAMSHOT_VIRUSTOTAL_API_KEY=paste_your_virustotal_key_here
SCAMSHOT_ABUSEIPDB_API_KEY=paste_your_abuseipdb_key_here

# ============================================
# OPTIONAL: Google Safe Browsing (Recommended)
# ============================================
# SCAMSHOT_SAFE_BROWSING_API_KEY=paste_your_safe_browsing_key_here

# ============================================
# SECURITY SETTINGS (Optional)
# ============================================
SCAMSHOT_API_KEY_REQUIRED=false
SCAMSHOT_RATE_LIMIT_PER_MINUTE=60
SCAMSHOT_MAX_EMAIL_SIZE_MB=10.0
SCAMSHOT_ENABLE_CORS=true
SCAMSHOT_ALLOWED_ORIGINS=*
```

### Step 3: Replace Placeholder Values

Replace these placeholders with your actual API keys:
- `paste_your_openai_key_here` → Your OpenAI API key (starts with `sk-`)
- `paste_your_virustotal_key_here` → Your VirusTotal API key
- `paste_your_abuseipdb_key_here` → Your AbuseIPDB API key

### Step 4: Save and Restart

1. Save the `.env` file
2. Restart your FastAPI server
3. The app will automatically load the keys

---

## ✅ Example `.env` File

```bash
SCAMSHOT_AI_ENABLED=true
SCAMSHOT_AI_PROVIDER=openai
SCAMSHOT_AI_ENHANCED_ANALYSIS=true
SCAMSHOT_AI_EXPLANATIONS=true
SCAMSHOT_OPENAI_API_KEY=sk-proj-abc123xyz789...
SCAMSHOT_OPENAI_MODEL=gpt-4o-mini

SCAMSHOT_VIRUSTOTAL_API_KEY=a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6
SCAMSHOT_ABUSEIPDB_API_KEY=1234567890abcdefghijklmnopqrstuvwxyz
```

---

## 🔒 Security Notes

- ✅ **Never commit `.env` file to git** (it should be in `.gitignore`)
- ✅ **Keep your keys secret** - don't share them
- ✅ **Use different keys for development and production**

---

## 🧪 Testing After Setup

1. Restart the FastAPI server
2. Analyze an email
3. Check for:
   - "AI-Powered Analysis" indicator in results
   - VirusTotal/AbuseIPDB checks in threat intelligence
   - AI-generated explanations
