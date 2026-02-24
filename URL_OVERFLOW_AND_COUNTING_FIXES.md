# URL Overflow and Counting Fixes

## ✅ Issues Fixed

### 1. **URL Overflow Problem**
**Problem:** URLs were still overflowing beyond card boundaries despite previous fixes.

**Root Cause:**
- Container elements didn't have proper width constraints
- URL text elements needed additional CSS properties
- Missing `box-sizing: border-box` on containers

**Solution:**
- Added `overflow-wrap: anywhere` (more aggressive than `break-word`)
- Added `width: 100%` and `max-width: 100%` to URL value elements
- Added `box-sizing: border-box` to all containers
- Added `overflow-x: hidden` to parent containers
- Added inline style to URL elements for extra enforcement
- Ensured all parent containers have proper width constraints

**CSS Changes:**
```css
.url-card {
    max-width: 100%;
    box-sizing: border-box;
}

.url-value {
    overflow-wrap: anywhere;  /* More aggressive wrapping */
    width: 100%;
    max-width: 100%;
    box-sizing: border-box;
    display: block;
}

.results-section {
    width: 100%;
    max-width: 100%;
    box-sizing: border-box;
    overflow-x: hidden;
}

.analysis-section {
    width: 100%;
    max-width: 100%;
    box-sizing: border-box;
    overflow: hidden;
}
```

---

### 2. **URL Counting Issue**
**Problem:** Summary cards showed "0" for URLs analyzed and suspicious URLs, even when URLs were detected in indicators.

**Root Cause:**
- Only checking `report.url_findings` which might be empty
- Not extracting URLs from indicators that mention "URL analysis findings"
- URLs in indicators weren't being counted

**Solution:**
- **Multi-source URL collection:**
  - Check `report.url_findings` (primary source)
  - Check `report.urls` (alternative property name)
  - Extract URLs from indicators that mention "URL" or "link"
  - Parse URLs from indicator evidence and descriptions using regex

- **Improved URL extraction:**
  - Regex pattern: `/https?:\/\/[^\s\)\]\}]+/gi`
  - Cleans trailing punctuation from URLs
  - Deduplicates URLs across sources
  - Preserves malicious/suspicious flags from indicators

- **Better counting logic:**
  - Counts all collected URLs for "URLs Analyzed"
  - Counts suspicious URLs (malicious, obfuscated, unknown domain, etc.)
  - **NEW:** Added separate "Malicious URLs" count card
  - Properly detects suspicious/malicious status from multiple sources

**JavaScript Changes:**
```javascript
// Collect URLs from multiple sources
const urlFindings = report.url_findings || report.urls || [];
const allUrls = [];

// Extract from indicators
report.indicators.forEach(indicator => {
    if (indicator.title.toLowerCase().includes('url')) {
        // Extract URLs from evidence and description
        // Mark as malicious/suspicious based on indicator title
    }
});

// Add from url_findings/urls
urlFindings.forEach(url => {
    // Add to allUrls with proper structure
});

// Count suspicious and malicious separately
const suspiciousUrls = allUrls.filter(/* ... */);
const maliciousUrls = allUrls.filter(/* ... */);
```

---

## 📊 New Summary Cards

The summary section now shows **5 cards** instead of 4:

1. **Threat Indicators** - Total number of indicators
2. **URLs Analyzed** - Total URLs found (from all sources)
3. **Suspicious URLs** - URLs flagged as suspicious
4. **Malicious URLs** - URLs flagged as malicious (NEW!)
5. **Confidence** - Analysis confidence score

---

## 🔍 URL Detection Sources

URLs are now collected from:

1. **`report.url_findings`** - Primary URL analysis results
2. **`report.urls`** - Alternative property name
3. **Indicators with "URL" in title** - Extracted from evidence/description
4. **Indicators with "link" in title** - Extracted from evidence/description

---

## 🎯 Detection Logic

### Suspicious URL Detection:
- `is_malicious === true`
- `is_obfuscated === true`
- `is_unknown_domain === true`
- `is_suspicious === true`
- `suspicious_path === true`
- `link_text_mismatch === true`
- URL text contains "malicious" or "suspicious"
- Extracted from indicator with "malicious" in title

### Malicious URL Detection:
- `is_malicious === true`
- Extracted from indicator with "malicious" in title

---

## 🧪 Testing

To verify the fixes:

1. **Test URL Overflow:**
   - Analyze an email with very long URLs
   - Verify URLs wrap within cards
   - Check no horizontal scrolling is needed

2. **Test URL Counting:**
   - Analyze an email with URLs in indicators
   - Verify summary cards show correct counts
   - Check that "URLs Analyzed" > 0 when URLs exist
   - Check that "Suspicious URLs" and "Malicious URLs" show correct counts

3. **Test URL Display:**
   - Verify URLs appear in the URL Analysis section
   - Check expand/collapse functionality
   - Verify copy button works

---

## 📝 Files Modified

1. **`web/static/app.js`**
   - Improved URL collection from multiple sources
   - Better URL extraction from indicators
   - Enhanced counting logic
   - Added malicious URL count card

2. **`web/static/style.css`**
   - Fixed URL overflow with comprehensive CSS
   - Added width constraints to all containers
   - Added `overflow-wrap: anywhere` for aggressive wrapping
   - Added `box-sizing: border-box` throughout

---

**Both issues are now fixed!** ✅
- URLs no longer overflow
- URL counts are accurate and include all sources
