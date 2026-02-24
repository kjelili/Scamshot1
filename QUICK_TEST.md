# ⚡ Quick Test Guide - 5 Minutes

## Fastest Way to Test ScamShot

### 1. Start Server (30 seconds)
```powershell
cd "C:\Users\DeLL\Desktop\Ready to deploy\Scamshot1"
python -m uvicorn api.app:app --reload --host 127.0.0.1 --port 8000
```

Wait for: `INFO: Application startup complete.`

---

### 2. Open Browser (10 seconds)
- Go to: `http://localhost:8000`
- Should see: ScamShot landing page

---

### 3. Test Email Analysis (1 minute)

**Paste this test email:**
```
From: suspicious@phishing.com
To: victim@example.com
Subject: Urgent: Verify Your Account Now
Date: Mon, 1 Jan 2024 12:00:00 +0000

Click here immediately: http://evil.com/phishing
Your account will be closed if you don't act now!
```

**Click "Analyze Email"**

**Expected**: Results show with risk score, indicators, URL analysis

---

### 4. Test Dark Mode (10 seconds)
- Click 🌙 button in header
- Page should turn dark
- Reload page - should stay dark

---

### 5. Test Exports (30 seconds)
- Click "PDF" - file downloads
- Click "JSON" - file downloads
- Click "CSV" - file downloads

---

### 6. Test History (30 seconds)
- Click "History" in nav
- Should see analyzed email
- Try search/filter
- Click "Export"

---

### 7. Test Dashboard (20 seconds)
- Click "Dashboard" in nav
- Should see statistics
- Click "Customize" button
- Try dragging widgets

---

### 8. Test API (30 seconds)
Open new terminal:
```powershell
curl http://localhost:8000/health
curl http://localhost:8000/history/stats
```

Open browser:
- Go to: `http://localhost:8000/docs`
- Should see Swagger UI

---

### 9. Check Console (10 seconds)
- Press F12
- Go to Console tab
- Should see: "ScamShot Web App initialized v3.0"
- No red errors

---

### 10. Done! ✅

**If all above work = Application is functioning correctly!**

For detailed testing, see `HOW_TO_TEST.md` or `TESTING_GUIDE.md`
