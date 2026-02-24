# 🔧 API Keys Fix Guide

## ❌ Issues Found

### 1. **EmailRep.io API Key** - Format Error

**Problem:** The API key has URL parameters appended to it.

**Current (WRONG):**
```bash
SCAMSHOT_EMAILREP_API_KEY=8VhcWApSLJuvOSt5FgpFruzuJPAHOSit&url=https%3A%2F%2Fgoogle.com
```

**Fixed (CORRECT):**
```bash
SCAMSHOT_EMAILREP_API_KEY=8VhcWApSLJuvOSt5FgpFruzuJPAHOSit
```

**What happened:** It looks like you copied the key from a URL or API documentation that included query parameters. The API key should **ONLY** be the key itself, without any `&url=` or other parameters.

---

### 2. **IPQualityScore API Key** - Invalid Key

**Current:**
```bash
SCAMSHOT_IPQUALITYSCORE_API_KEY=8VhcWApSLJuvOSt5FgpFruzuJPAHOSit
```

**Status:** Format looks correct, but API test shows it as **invalid**.

**Possible reasons:**
- ❌ Key is incorrect/typo
- ❌ Key has expired
- ❌ Key doesn't have API access enabled
- ❌ Account doesn't have API permissions

**Action Required:**
1. Go to [IPQualityScore Dashboard](https://www.ipqualityscore.com/)
2. Sign in to your account
3. Go to API section
4. Verify your API key matches: `8VhcWApSLJuvOSt5FgpFruzuJPAHOSit`
5. If different, copy the correct key
6. If same but still invalid, check:
   - API access is enabled for your account
   - Your account is active
   - You haven't exceeded rate limits

---

## ✅ How to Fix

### Step 1: Fix EmailRep.io Key

1. Open your `.env` file
2. Find this line:
   ```bash
   SCAMSHOT_EMAILREP_API_KEY=8VhcWApSLJuvOSt5FgpFruzuJPAHOSit&url=https%3A%2F%2Fgoogle.com
   ```
3. Replace it with:
   ```bash
   SCAMSHOT_EMAILREP_API_KEY=8VhcWApSLJuvOSt5FgpFruzuJPAHOSit
   ```
4. **Remove everything after the key** (the `&url=...` part)

---

### Step 2: Verify IPQualityScore Key

1. Go to [IPQualityScore](https://www.ipqualityscore.com/)
2. Sign in
3. Navigate to API/Dashboard section
4. Copy your API key
5. Update `.env`:
   ```bash
   SCAMSHOT_IPQUALITYSCORE_API_KEY=your_actual_key_here
   ```

---

### Step 3: Test Again

After fixing, run the test:

```bash
python test_all_api_keys.py
```

You should see:
- ✅ EmailRep.io: **Working** (after removing URL parameters)
- ✅ IPQualityScore: **Working** (after getting correct key)

---

## 📋 Quick Copy-Paste Fix

Replace these lines in your `.env` file:

**Before:**
```bash
SCAMSHOT_EMAILREP_API_KEY=8VhcWApSLJuvOSt5FgpFruzuJPAHOSit&url=https%3A%2F%2Fgoogle.com
SCAMSHOT_IPQUALITYSCORE_API_KEY=8VhcWApSLJuvOSt5FgpFruzuJPAHOSit
```

**After:**
```bash
SCAMSHOT_EMAILREP_API_KEY=8VhcWApSLJuvOSt5FgpFruzuJPAHOSit
SCAMSHOT_IPQUALITYSCORE_API_KEY=your_correct_ipqualityscore_key_here
```

---

## 🔍 How to Get Correct API Keys

### EmailRep.io:
1. Visit: https://emailrep.io/
2. Sign in or create account
3. Go to API section
4. Copy your API key (should look like: `8VhcWApSLJuvOSt5FgpFruzuJPAHOSit`)
5. **Important:** Copy ONLY the key, not any URL parameters

### IPQualityScore:
1. Visit: https://www.ipqualityscore.com/
2. Sign in or create account
3. Go to Dashboard → API
4. Copy your API key
5. Verify it's active and has API access enabled

---

## ✅ Expected Results After Fix

After fixing both keys, running `python test_all_api_keys.py` should show:

```
✅ Working: 7
❌ Invalid: 0
⚪ Not Configured: 1
```

All configured APIs should be working!

---

## 🎯 Summary

**EmailRep.io:** ✅ **Easy Fix** - Just remove the `&url=...` part  
**IPQualityScore:** ⚠️ **Needs Verification** - Check if key is correct in dashboard

---

**Last Updated:** 2026-01-21  
**Status:** Ready to fix
