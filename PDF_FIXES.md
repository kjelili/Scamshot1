# PDF Report Fixes

## Issues Fixed

### 1. ✅ Logo Not Shown
**Problem:** PDF report had no logo displayed.

**Solution:** Added a prominent logo using the 🔒 emoji with proper styling:
- Large, centered logo (36pt font)
- Brand color (#4f46e5)
- Positioned at the top of the report

### 2. ✅ Subject Shows "Unknown" or "N/A"
**Problem:** Email subject was not being extracted and passed to PDF generation.

**Solution:** 
- Modified `api/app.py` to extract subject from raw email using `parse_email_raw()`
- Added fallback to check report metadata if parsing fails
- Subject is now properly displayed in the PDF

**Code Changes:**
```python
# Extract subject from email
email_subject = None
try:
    from scamshot.core.email_parse import parse_email_raw
    parsed = parse_email_raw(req.raw_email)
    email_subject = parsed.subject or None
except Exception:
    pass
```

### 3. ✅ SPF, DKIM, DMARC Showing "Unknown"
**Problem:** PDF was trying to access wrong field names:
- Tried `header_auth.spf` instead of `header_auth.spf_observed`
- Tried `header_auth.dkim` instead of `header_auth.dkim_present` (boolean)
- Tried `header_auth.dmarc` instead of `header_auth.dmarc_policy`

**Solution:**
- Fixed field access to use correct schema fields:
  - `spf_observed` → formatted as "✅ Pass" or "❌ Fail"
  - `dkim_present` → formatted as "✅ Present" or "❌ Missing"
  - `dmarc_policy` → formatted based on policy value
- Enhanced `_format_auth_status()` to handle more status types

**Code Changes:**
```python
# Get SPF status (spf_observed field)
spf_observed = getattr(header_auth, 'spf_observed', None)
spf_status = _format_auth_status(spf_observed) if spf_observed else "Unknown"

# Get DKIM status (dkim_present is boolean)
dkim_present = getattr(header_auth, 'dkim_present', False)
dkim_status = "✅ Present" if dkim_present else "❌ Missing"

# Get DMARC status (dmarc_policy field)
dmarc_policy = getattr(header_auth, 'dmarc_policy', None)
dmarc_status = _format_auth_status(dmarc_policy) if dmarc_policy else "Unknown"
```

## Testing

After these fixes, the PDF report should now:
1. ✅ Display a logo at the top
2. ✅ Show the correct email subject
3. ✅ Display accurate SPF, DKIM, and DMARC authentication status

## Files Modified

1. `api/app.py` - Added subject extraction
2. `scamshot/core/integrations/pdf_report.py` - Fixed logo, subject fallback, and authentication field access
