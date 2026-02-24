# 🚀 Quick Setup Guide - API Keys

## 📍 Where to Paste Your API Keys

**Create a file named `.env` in this location:**
```
C:\Users\DeLL\Desktop\Ready to deploy\Scamshot1\.env
```

## 📝 Copy This Template and Replace with Your Keys

```bash
# AI Integration (OpenAI)
SCAMSHOT_AI_ENABLED=true
SCAMSHOT_AI_PROVIDER=openai
SCAMSHOT_AI_ENHANCED_ANALYSIS=true
SCAMSHOT_AI_EXPLANATIONS=true
SCAMSHOT_OPENAI_API_KEY=YOUR_OPENAI_KEY_HERE
SCAMSHOT_OPENAI_MODEL=gpt-4o-mini

# Threat Intelligence
SCAMSHOT_VIRUSTOTAL_API_KEY=YOUR_VIRUSTOTAL_KEY_HERE
SCAMSHOT_ABUSEIPDB_API_KEY=YOUR_ABUSEIPDB_KEY_HERE
```

## ✅ Steps

1. **Create `.env` file** in the project root folder
2. **Copy the template above** into the file
3. **Replace** `YOUR_OPENAI_KEY_HERE`, `YOUR_VIRUSTOTAL_KEY_HERE`, `YOUR_ABUSEIPDB_KEY_HERE` with your actual keys
4. **Save the file**
5. **Restart your FastAPI server**

## 🧪 Test It Works

Run this command to test all integrations:

```powershell
python test_ai_integration.py
```

Or test via the web interface:
1. Start server: `python -m uvicorn api.app:app --reload`
2. Open: `http://127.0.0.1:8000`
3. Analyze an email
4. Look for "AI-Powered Analysis" in results

---

**That's it! Your integrations are ready to use.** 🎉
