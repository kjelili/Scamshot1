# Hidden Text Severity Review and Fix

## 🔍 Issue Identified

The user reported that "hidden text" is always flagged as the highest severity (high), which seems inappropriate. Hidden text is common in legitimate marketing emails (e.g., unsubscribe links, tracking pixels, email client compatibility code).

## 📊 Current Behavior

### Before Fix:
- Hidden text was marked as **"high"** severity if `hidden_text_adj >= 0.5`
- Hidden text was marked as **"medium"** severity if `hidden_text_adj < 0.5`
- This meant:
  - Marketing emails (adj=0.3) → **medium** ✅ (correct)
  - Transactional emails (adj=0.5) → **high** ❌ (too strict)
  - Business emails (adj=1.0) → **high** ✅ (correct)
  - Personal emails (adj=1.5) → **high** ✅ (correct)

### Problem:
- Transactional and automated emails with `hidden_text_adj = 0.5` were still getting **"high"** severity
- This is too strict because these email types may legitimately use hidden text for:
  - Email client compatibility
  - Accessibility features
  - Unsubscribe mechanisms
  - Tracking pixels (common in transactional emails)

## ✅ Fix Applied

### New Severity Logic:
```python
if hidden_text_adj <= 0.3:
    severity = "low"      # Marketing emails - very common practice
elif hidden_text_adj <= 0.5:
    severity = "medium"   # Transactional/Automated - may be legitimate
elif hidden_text_adj <= 0.8:
    severity = "medium"   # Slightly suspicious
else:
    severity = "high"     # Business/Personal - suspicious
```

### Context Adjustments (from `context_classifier.py`):
- **Marketing emails**: `hidden_text_adj = 0.3` → **"low"** severity
- **Transactional emails**: `hidden_text_adj = 0.5` → **"medium"** severity
- **Automated emails**: `hidden_text_adj = 0.5` → **"medium"** severity
- **Business emails**: `hidden_text_adj = 1.0` → **"high"** severity
- **Personal emails**: `hidden_text_adj = 1.5` → **"high"** severity

## 📈 Impact

### Score Contribution:
- The **risk score** is still adjusted by context (15 * adjustment)
- Marketing: 15 * 0.3 = **4.5 points** (was 15)
- Transactional: 15 * 0.5 = **7.5 points** (was 15)
- Business: 15 * 1.0 = **15 points** (unchanged)
- Personal: 15 * 1.5 = **22.5 points** (increased)

### Severity Display:
- Marketing emails: Shows as **"low"** severity indicator
- Transactional/Automated: Shows as **"medium"** severity indicator
- Business/Personal: Shows as **"high"** severity indicator

## 🎯 Rationale

1. **Marketing emails** commonly use hidden text for:
   - Unsubscribe links (required by law)
   - Email client compatibility code
   - Tracking pixels
   - This is **legitimate and expected**

2. **Transactional/Automated emails** may use hidden text for:
   - Email client compatibility
   - Accessibility features
   - Should be **medium** severity (investigate but not alarm)

3. **Business/Personal emails** should not have hidden text:
   - Indicates potential phishing/evasion
   - Should be **high** severity (suspicious)

## 📝 Files Modified

- `core/scoring.py` - Updated severity logic for hidden text detection

## ✅ Result

Hidden text severity is now **context-aware** and appropriately reflects the email type:
- Marketing emails: **Low** severity (expected)
- Transactional/Automated: **Medium** severity (investigate)
- Business/Personal: **High** severity (suspicious)

This prevents false positives while still catching malicious use of hidden text in inappropriate contexts.
