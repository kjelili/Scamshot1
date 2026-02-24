# 🧪 How to Test ScamShot - Step-by-Step Guide

## Prerequisites

1. **Python 3.8+** installed
2. **Dependencies** installed (`pip install -r requirements.txt`)
3. **Terminal/PowerShell** ready

---

## Step 1: Start the Server

### Windows PowerShell:
```powershell
cd "C:\Users\DeLL\Desktop\Ready to deploy\Scamshot1"
python -m uvicorn api.app:app --reload --host 127.0.0.1 --port 8000
```

### What You Should See:
```
INFO:     Uvicorn running on http://127.0.0.1:8000 (Press CTRL+C to quit)
INFO:     Started reloader process
INFO:     Started server process
INFO:     Waiting for application startup.
INFO:     Application startup complete.
```

✅ **Server is running!**

---

## Step 2: Open the Web Interface

1. **Open your browser**
2. **Navigate to**: `http://localhost:8000`
3. **You should see**: ScamShot landing page with "Analyze Your Email" section

✅ **Web interface loaded!**

---

## Step 3: Test Basic Email Analysis

### Option A: Paste Email Content

1. Click **"Paste Email"** tab
2. Paste a sample email:
```
From: test@example.com
To: user@example.com
Subject: Test Email
Date: Mon, 1 Jan 2024 12:00:00 +0000

This is a test email with a suspicious link: http://evil.com/phishing
```

3. Click **"Analyze Email"** button
4. **Wait for results** (few seconds)
5. **Verify**: Results section appears with:
   - Risk Score
   - Verdict
   - Threat Indicators
   - URL Analysis

✅ **Basic analysis works!**

---

## Step 4: Test Dark Mode

1. **Look at header** - find the 🌙 button (theme toggle)
2. **Click the theme toggle** button
3. **Verify**: Page switches to dark mode
4. **Reload page** (F5 or Ctrl+R)
5. **Verify**: Theme persists (still dark mode)

✅ **Dark mode works!**

---

## Step 5: Test Export Options

1. **After analyzing an email**, scroll to results
2. **Find export buttons**: PDF, JSON, CSV
3. **Click "PDF"** - verify PDF downloads
4. **Click "JSON"** - verify JSON file downloads  
5. **Click "CSV"** - verify CSV file downloads

✅ **Exports work!**

---

## Step 6: Test History Feature

1. **Analyze 2-3 different emails** (repeat Step 3)
2. **Click "History"** in navigation menu
3. **Verify**: History page shows all analyzed emails
4. **Try searching**: Type in search box
5. **Try filtering**: Select "High Risk" from dropdown
6. **Click "Export"** button - verify CSV downloads

✅ **History works!**

---

## Step 7: Test Bulk Analysis

1. **Go back to "Analyze"** section
2. **Click "Upload File"** tab
3. **Select multiple .eml or .txt files** (if you have test emails)
4. **Verify**: Files appear in selected files list
5. **Click "Analyze X Email(s)"** button
6. **Watch**: Progress bar appears and updates
7. **Verify**: Results grid shows all analyses
8. **Check**: Summary statistics at bottom

✅ **Bulk analysis works!**

---

## Step 8: Test Dashboard

1. **Click "Dashboard"** in navigation
2. **Verify**: Dashboard shows statistics
3. **Click "🔄 Refresh"** button
4. **Verify**: Statistics update

### Test Dashboard Customization:
1. **Click "⚙️ Customize"** button
2. **Verify**: Edit mode activates
3. **Try dragging** a widget card
4. **Click "✕"** on a widget - verify it removes
5. **Click "+ Add"** on an available widget
6. **Click "💾 Save Layout"**
7. **Reload page** - verify layout persists

✅ **Dashboard customization works!**

---

## Step 9: Test Keyboard Shortcuts

1. **Press `Ctrl+D`** - verify dashboard opens
2. **Press `Ctrl+N`** - verify analyze section opens
3. **Press `Ctrl+H`** - verify history opens
4. **Press `Ctrl+/`** - verify help dialog shows
5. **Press `Escape`** while typing in search - verify clears

✅ **Keyboard shortcuts work!**

---

## Step 10: Test Collaboration

1. **Analyze an email** (if not already)
2. **Look for "🔗 Share"** button in results
3. **Click "Share"** button
4. **Verify**: Collaboration panel opens
5. **Click "Generate Share Link"**
6. **Verify**: Share link appears
7. **Click "Copy"** button
8. **Type a comment** in comment box
9. **Click "Post Comment"**
10. **Verify**: Comment appears in comments list

✅ **Collaboration works!**

---

## Step 11: Test API Endpoints

### Open New Terminal (Keep server running)

### Test Health Check:
```powershell
curl http://localhost:8000/health
```

**Expected**: `{"status":"ok"}`

### Test API Info:
```powershell
curl http://localhost:8000/api/info
```

**Expected**: JSON with version and features

### Test History Endpoint:
```powershell
curl http://localhost:8000/history
```

**Expected**: JSON with history entries

### Test History Stats:
```powershell
curl http://localhost:8000/history/stats
```

**Expected**: JSON with statistics

### Test Proxy Stats:
```powershell
curl http://localhost:8000/proxy/stats
```

**Expected**: JSON with proxy statistics

✅ **API endpoints work!**

---

## Step 12: Test API Documentation

1. **Open browser**
2. **Navigate to**: `http://localhost:8000/docs`
3. **Verify**: Swagger UI loads
4. **Try an endpoint**: Click "Try it out" on any endpoint
5. **Navigate to**: `http://localhost:8000/redoc`
6. **Verify**: ReDoc loads

✅ **API documentation works!**

---

## Step 13: Test PWA Features

1. **Open browser DevTools** (F12)
2. **Go to "Application" tab**
3. **Click "Service Workers"** in left sidebar
4. **Verify**: Service worker registered (status: activated and running)
5. **Click "Manifest"** in left sidebar
6. **Verify**: Manifest loads with app details
7. **Check browser address bar** for install icon (if supported)

✅ **PWA works!**

---

## Step 14: Test Accessibility

1. **Tab through the interface** (Press Tab key repeatedly)
2. **Verify**: Focus indicators appear (blue outline)
3. **Verify**: All interactive elements are reachable
4. **Test skip link**: Press Tab on page load - should see "Skip to main content"
5. **Verify**: All buttons have proper labels

✅ **Accessibility works!**

---

## Step 15: Test Advanced Features

### Test Search & Filtering:
1. **Analyze an email** with multiple URLs/indicators
2. **In results section**, find filters
3. **Type in search box** - verify results filter
4. **Select "High"** from severity filter - verify filtering
5. **Select "URLs"** from type filter - verify filtering
6. **Click "Clear Filters"** - verify resets

✅ **Search & filtering works!**

---

## Step 16: Browser Console Check

1. **Open DevTools** (F12)
2. **Go to "Console" tab**
3. **Look for errors** (red text)
4. **Verify**: Should see "ScamShot Web App initialized v3.0"
5. **Check for warnings** (yellow text)

✅ **No console errors!**

---

## Step 17: Test API Analysis Endpoint

### Using curl (PowerShell):
```powershell
$body = @{
    raw_email = "From: test@example.com`nTo: user@example.com`nSubject: Test`n`nBody content"
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://localhost:8000/analyze" -Method POST -Body $body -ContentType "application/json"
```

**Expected**: JSON response with analysis results

✅ **API analysis works!**

---

## Step 18: Test Export Endpoints

### Test JSON Export:
```powershell
$body = @{
    raw_email = "From: test@example.com`nSubject: Test`n`nBody"
} | ConvertTo-Json

Invoke-WebRequest -Uri "http://localhost:8000/export/json" -Method POST -Body $body -ContentType "application/json" -OutFile "test_export.json"

# Check file was created
Get-Item test_export.json
```

✅ **JSON export works!**

---

## 🎯 Quick Test Checklist

Run through these quickly:

- [ ] Server starts (`python -m uvicorn api.app:app --reload`)
- [ ] Web interface loads (`http://localhost:8000`)
- [ ] Can analyze email (paste and analyze)
- [ ] Results display correctly
- [ ] Dark mode toggle works
- [ ] Export buttons work (PDF, JSON, CSV)
- [ ] History shows analyzed emails
- [ ] Dashboard loads and shows stats
- [ ] Keyboard shortcuts work
- [ ] API docs load (`/docs`)
- [ ] No console errors
- [ ] No 500 errors in server logs

---

## 🐛 Troubleshooting

### Server Won't Start
```powershell
# Check if port is in use
netstat -ano | findstr :8000

# Try different port
python -m uvicorn api.app:app --reload --port 8001
```

### Import Errors
```powershell
# Install dependencies
pip install -r requirements.txt

# Check Python version
python --version  # Should be 3.8+
```

### Browser Issues
```powershell
# Clear browser cache
# Chrome: Ctrl+Shift+Delete
# Or use Incognito/Private mode
```

### API Errors
```powershell
# Check server logs in terminal
# Look for error messages
# Verify endpoints exist at /docs
```

---

## ✅ Success Indicators

You'll know everything works when:

1. ✅ Server starts without errors
2. ✅ Web interface loads completely
3. ✅ Can analyze emails and see results
4. ✅ All buttons work
5. ✅ No errors in browser console
6. ✅ No errors in server terminal
7. ✅ API endpoints return valid JSON
8. ✅ Exports download files
9. ✅ History displays entries
10. ✅ Dark mode toggles and persists

---

## 📊 Test Results Log

Keep track of what you test:

| Feature | Status | Notes |
|---------|--------|-------|
| Server Startup | ⬜ | |
| Web Interface | ⬜ | |
| Email Analysis | ⬜ | |
| Dark Mode | ⬜ | |
| Export PDF | ⬜ | |
| Export JSON | ⬜ | |
| Export CSV | ⬜ | |
| History | ⬜ | |
| Dashboard | ⬜ | |
| Keyboard Shortcuts | ⬜ | |
| API Docs | ⬜ | |
| Bulk Analysis | ⬜ | |
| Collaboration | ⬜ | |
| Dashboard Customization | ⬜ | |
| PWA | ⬜ | |
| Accessibility | ⬜ | |

---

## 🚀 Next Steps After Testing

1. **Fix any issues** you find
2. **Configure API keys** (see `API_KEYS_AND_CONFIGURATION_GUIDE.md`)
3. **Deploy to production** (see `DEPLOYMENT_CHECKLIST.md`)
4. **Set up monitoring**
5. **Collect user feedback**

---

## 💡 Tips

- **Keep server running** while testing
- **Use browser DevTools** (F12) to debug
- **Check server terminal** for backend errors
- **Test in different browsers** if possible
- **Test on mobile** if deploying for mobile users

---

**Happy Testing!** 🧪✨
