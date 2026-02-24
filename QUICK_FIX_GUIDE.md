# Quick Fix Guide - Changes Not Showing

## ⚡ Quick Steps (30 seconds)

1. **Hard Refresh Browser**: Press `Ctrl + F5` (Windows) or `Cmd + Shift + R` (Mac)

2. **Check Console**: Press `F12` → Console tab
   - Should see: `ScamShot Web App initialized v2.0`
   - If you see `v2.0`, new code is loaded! ✅

3. **If Still Not Working**: Restart server
   ```powershell
   # Stop: Ctrl + C
   # Start:
   python -m uvicorn api.app:app --reload --host 127.0.0.1 --port 8000
   ```

## 🔍 What I Fixed

### 1. **Cache-Busting Added**
- Added `?v=2.0` to CSS and JS files
- Forces browser to reload even if cached

### 2. **No-Cache Headers**
- Added headers to prevent caching of static files
- Server now sends `Cache-Control: no-cache` for `/static/` files

### 3. **Console Logging**
- Added version check in console
- You can verify new code is running

## ✅ Verify Fixes Are Working

After hard refresh, test:

1. **URL Overflow**: 
   - Analyze an email with long URLs
   - URLs should wrap within cards (no overflow)

2. **URL Classification**:
   - If indicator says "Malicious URL detected"
   - URL Analysis should show "🚨 Malicious URL" (not "Safe URL")

3. **URL Counting**:
   - Summary cards should show correct counts
   - "Malicious URLs" card should show correct number

## 🐛 Still Not Working?

1. **Clear Browser Cache Completely**:
   - Chrome: Settings → Privacy → Clear browsing data → Cached images
   - Firefox: Settings → Privacy → Clear Data → Cache

2. **Try Incognito/Private Window**:
   - Opens with no cache
   - Good for testing

3. **Check Server Logs**:
   - Look for any errors in terminal
   - Server should show: `Application startup complete`

4. **Verify Files Updated**:
   - Check `web/static/app.js` has `v2.0` in console.log
   - Check `web/templates/index.html` has `?v=2.0` in script tags

---

**Most likely fix: Just do a hard refresh (`Ctrl + F5`)!** 🚀
