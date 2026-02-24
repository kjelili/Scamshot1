# How to Test ScamShot Locally

## Quick Start (3 Steps)

### Step 1: Install Dependencies
```powershell
cd "C:\Users\DeLL\Desktop\Ready to deploy\Scamshot1"
pip install -r requirements.txt
```

### Step 2: Start the Server
```powershell
python -m uvicorn api.app:app --reload --host 127.0.0.1 --port 8000
```

**Expected Output:**
```
INFO:     Uvicorn running on http://127.0.0.1:8000
INFO:     Application startup complete.
```

### Step 3: Open in Browser
- **Web Interface**: http://localhost:8000
- **API Docs**: http://localhost:8000/docs

---

## Testing the Web Interface

### Test Email Analysis

1. **Go to**: http://localhost:8000
2. **Click**: "Paste Email" tab
3. **Paste this test email**:

```
From: "PayPal Support" <support@gmail.com>
To: user@example.com
Subject: Urgent: Verify Your Account

Your PayPal account has been limited. Click here to verify:
https://paypal-verify.example.com/verify
```

4. **Click**: "🔍 Analyze Email" button
5. **Wait**: Results should appear in a few seconds

### What You Should See

After analysis, you should see:
- ✅ Risk Score (0-100)
- ✅ Verdict (safe/suspicious/phishing-likely)
- ✅ Threat Indicators list
- ✅ AI Explainability section
- ✅ Threat Visualization section
- ✅ Remediation Suggestions section
- ✅ Community Intel section
- ✅ Forensics section

---

## Testing API Endpoints

### Method 1: Interactive API Docs (Easiest)

1. Go to: **http://localhost:8000/docs**
2. Click on `/analyze` endpoint
3. Click **"Try it out"**
4. Paste email content in the request body
5. Click **"Execute"**
6. See the response

### Method 2: Using PowerShell

```powershell
$email = @"
From: test@example.com
To: user@example.com
Subject: Test Email

This is a test email.
"@

$body = @{
    raw_email = $email
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://localhost:8000/analyze" -Method POST -Body $body -ContentType "application/json"
```

### Method 3: Using Python

```python
import requests

response = requests.post(
    "http://localhost:8000/analyze",
    json={
        "raw_email": """From: test@example.com
Subject: Test
This is a test email."""
    }
)

print(response.json())
```

---

## Running Tests

```powershell
# Run all tests
python -m pytest -v

# Should show: 69 passed
```

---

## Troubleshooting

### ❌ Error: "Module not found"
**Fix:**
```powershell
pip install -r requirements.txt
```

### ❌ Error: "Port 8000 already in use"
**Fix:**
```powershell
# Use different port
python -m uvicorn api.app:app --reload --port 8001
```

### ❌ Error: "Analysis failed"
**Check:**
1. Look at the server terminal for error messages
2. Check browser console (F12) for JavaScript errors
3. Verify email content is valid

### ❌ Web interface not loading
**Fix:**
1. Verify `web/templates/index.html` exists
2. Verify `web/static/style.css` exists
3. Restart the server

---

## Quick Test Checklist

- [ ] Server starts without errors
- [ ] http://localhost:8000 loads
- [ ] Can paste email and click "Analyze"
- [ ] Results display correctly
- [ ] http://localhost:8000/docs works
- [ ] http://localhost:8000/health returns `{"status": "ok"}`

---

## Sample Test Email

Save this as `test_email.txt`:

```
From: "PayPal Support" <support@gmail.com>
To: user@example.com
Subject: Urgent: Verify Your Account
Date: Mon, 1 Jan 2024 12:00:00 +0000

Dear Customer,

Your PayPal account has been temporarily limited due to suspicious activity.

Please verify your account immediately by clicking the link below:

https://paypal-verify.example.com/verify?token=abc123

If you do not verify within 24 hours, your account will be permanently suspended.

Thank you,
PayPal Security Team
```

**This should trigger:**
- Display name impersonation
- Urgency language
- Suspicious URL
- Risk score: 50-80

---

## Next Steps

Once testing works:
1. Customize the interface in `web/templates/index.html`
2. Configure settings in `.env` file
3. Deploy to production

---

**Happy Testing! 🚀**
