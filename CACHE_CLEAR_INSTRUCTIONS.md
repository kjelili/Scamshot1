# How to Clear Cache and See Changes

## 🚨 Problem: Changes Not Showing

If you reloaded the app and don't see the fixes, it's likely a **browser cache issue**. The browser is serving old cached JavaScript and CSS files.

## ✅ Solution: Force Browser to Reload

### Method 1: Hard Refresh (Easiest)

**Windows/Linux:**
- Press `Ctrl + F5` OR
- Press `Ctrl + Shift + R` OR
- Press `Shift + F5`

**Mac:**
- Press `Cmd + Shift + R` OR
- Press `Cmd + Option + R`

### Method 2: Clear Browser Cache

**Chrome/Edge:**
1. Press `F12` to open DevTools
2. Right-click the refresh button
3. Select "Empty Cache and Hard Reload"

**Firefox:**
1. Press `Ctrl + Shift + Delete` (Windows) or `Cmd + Shift + Delete` (Mac)
2. Select "Cache"
3. Click "Clear Now"
4. Refresh the page

### Method 3: Disable Cache in DevTools

**Chrome/Edge:**
1. Press `F12` to open DevTools
2. Go to Network tab
3. Check "Disable cache" checkbox
4. Keep DevTools open while testing

**Firefox:**
1. Press `F12` to open DevTools
2. Go to Network tab
3. Check "Disable cache" checkbox
4. Keep DevTools open while testing

## 🔍 Verify Changes Are Loaded

After hard refresh, check the browser console (F12 → Console tab):

You should see:
```
ScamShot Web App initialized v2.0. API Base: http://127.0.0.1:8000
URL classification fix applied - checking indicators for malicious URLs
```

If you see "v2.0", the new code is loaded!

## 🔄 Restart Server (If Needed)

If hard refresh doesn't work:

1. **Stop the server**: Press `Ctrl + C` in the terminal
2. **Restart the server**:
   ```powershell
   python -m uvicorn api.app:app --reload --host 127.0.0.1 --port 8000
   ```
3. **Hard refresh** the browser (`Ctrl + F5`)

## 📝 What Changed

I've added cache-busting query parameters:
- `style.css?v=2.0`
- `app.js?v=2.0`

This forces the browser to reload these files even if cached.

## 🧪 Test the Fixes

After hard refresh:

1. **URL Overflow**: URLs should wrap within cards (no horizontal overflow)
2. **URL Classification**: URLs marked as "Malicious URL detected" in indicators should show as "🚨 Malicious URL" in URL Analysis section
3. **URL Counting**: Summary cards should show correct counts

---

**Try a hard refresh now (`Ctrl + F5`) and check the console!** 🚀
