# Setting Up AI Integration with OpenAI, VirusTotal, and AbuseIPDB

## 📋 Step-by-Step Setup Guide

### Step 1: Create/Update .env File

Create a `.env` file in the project root with your API keys:

```bash
# ============================================
# AI INTEGRATION (OpenAI)
# ============================================
SCAMSHOT_AI_ENABLED=true
SCAMSHOT_AI_PROVIDER=openai
SCAMSHOT_AI_ENHANCED_ANALYSIS=true
SCAMSHOT_AI_EXPLANATIONS=true
SCAMSHOT_OPENAI_API_KEY=your_openai_api_key_here
SCAMSHOT_OPENAI_MODEL=gpt-4o-mini

# ============================================
# THREAT INTELLIGENCE (VirusTotal & AbuseIPDB)
# ============================================
# Note: These will be configured through the Integration Marketplace
# or can be added to config.py if direct integration is needed

# ============================================
# OPTIONAL: Google Safe Browsing (Recommended)
# ============================================
# SCAMSHOT_SAFE_BROWSING_API_KEY=your_safe_browsing_key_here

# ============================================
# SECURITY SETTINGS (Recommended for Production)
# ============================================
SCAMSHOT_API_KEY_REQUIRED=false  # Set to true for production
SCAMSHOT_RATE_LIMIT_PER_MINUTE=60
SCAMSHOT_MAX_EMAIL_SIZE_MB=10.0
```

### Step 2: Verify Configuration

The app will automatically:
1. Load API keys from `.env` file
2. Enable AI features when `SCAMSHOT_AI_ENABLED=true`
3. Use OpenAI for enhanced analysis and explanations

### Step 3: Test AI Integration

After setting up, test by analyzing an email. You should see:
- "AI-Powered Analysis" indicator in results
- AI-generated explanations
- Enhanced risk scoring

---

## 🔧 Implementation Notes

### AI Integration Status
- ✅ **Already Implemented** in `scamshot/core/ai_analysis.py`
- ✅ **Already Integrated** in `core/pipeline.py` (lines 627-671)
- ✅ **Configuration Ready** in `core/config.py`

### VirusTotal & AbuseIPDB Status
- ⚠️ **Templates Available** in Integration Marketplace
- ⚠️ **Direct Integration** may need to be implemented
- ✅ **Can be configured** through Integration Marketplace UI

---

## 🚀 Next Steps

1. Create `.env` file with your keys
2. Restart the FastAPI server
3. Test AI features by analyzing an email
4. Configure VirusTotal/AbuseIPDB through Integration Marketplace if needed
