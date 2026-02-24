# 🚀 ScamShot Quick Start Guide

## Get Started in 3 Steps

### 1. Install Dependencies
```powershell
pip install -r requirements.txt
```

### 2. Configure Environment
```powershell
# Copy example env file
cp env_example.txt .env

# Edit .env file and add your API keys:
# - OPENAI_API_KEY (optional, for AI features)
# - VIRUSTOTAL_API_KEY (optional, for threat intelligence)
# - ABUSEIPDB_API_KEY (optional, for threat intelligence)
# - SCAMSHOT_API_KEY_REQUIRED=false (set to true for production)
```

### 3. Run the Server
```powershell
python -m uvicorn api.app:app --reload --host 127.0.0.1 --port 8000
```

### 4. Open in Browser
- **Web Interface**: http://localhost:8000
- **API Docs**: http://localhost:8000/docs
- **Health Check**: http://localhost:8000/health

---

## ✨ What You Get

### ✅ 16 Complete Features
- Dark Mode
- Export Options (PDF, JSON, CSV)
- Analysis History & Search
- Keyboard Shortcuts
- Bulk Email Analysis
- AI Summarization
- Interactive Visualizations
- Advanced Search & Filtering
- Collaboration Tools
- Customizable Dashboard
- PWA Support
- Full Accessibility
- SMTP Proxy
- Microsoft 365 Add-in
- Google Workspace Add-on

---

## 📖 Next Steps

1. **Test Features**: See `TESTING_GUIDE.md`
2. **Deploy**: See `DEPLOYMENT_CHECKLIST.md`
3. **Configure API Keys**: See `API_KEYS_AND_CONFIGURATION_GUIDE.md`

---

## 🎉 Ready to Use!

Your ScamShot application is ready to analyze emails and protect against threats! 🛡️
