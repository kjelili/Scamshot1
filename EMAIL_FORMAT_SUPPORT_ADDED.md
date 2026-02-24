# 📧 Additional Email Format Support Added

## ✅ New Formats Supported

**Date:** 2026-01-21  
**Status:** ✅ Complete - Added support for .mbox and .emlx formats

---

## 📋 Currently Supported Formats

### ✅ **Fully Supported:**

1. **.eml** (RFC822/MIME standard)
   - Native support
   - Standard email format
   - Works with all email clients

2. **.txt** (Raw email text)
   - Native support
   - Plain text email format
   - Headers + body in text format

3. **.msg** (Microsoft Outlook)
   - Requires `extract-msg` package
   - Converts to RFC822 format
   - Supports attachments and HTML content

4. **.mbox** (Unix mailbox format) ⭐ **NEW**
   - Extracts first email from mailbox file
   - Supports .mbox, .mboxrd, .mboxcl variants
   - Used by Thunderbird, Apple Mail, Unix mail clients

5. **.emlx** (Apple Mail format) ⭐ **NEW**
   - macOS email format
   - Supports both plist XML and RFC822 formats
   - Extracts email from Apple Mail archives

---

## 🔧 Implementation Details

### 1. **.mbox Format Support**

**What it is:**
- Unix mailbox format containing multiple emails in one file
- Emails separated by "From " lines
- Variants: `.mbox`, `.mboxrd`, `.mboxcl`, `.mboxcl2`

**How it works:**
- Detects "From " separator lines
- Extracts the first email message
- Converts to RFC822 format for analysis

**Code Location:** `scamshot/core/email_convert.py` → `mbox_to_eml()`

**Example:**
```python
# .mbox file contains:
# From sender@example.com Mon Jan 1 00:00:00 2024
# From: sender@example.com
# Subject: Test
# ...
# From sender2@example.com Mon Jan 2 00:00:00 2024
# ...

# Extracts first email (before second "From " line)
```

### 2. **.emlx Format Support**

**What it is:**
- Apple Mail format used on macOS
- Can be plist XML or plain RFC822
- Stores email metadata and content

**How it works:**
- Detects plist XML format
- Extracts email from plist data
- Falls back to RFC822 if already in that format

**Code Location:** `scamshot/core/email_convert.py` → `emlx_to_eml()`

**Example:**
```python
# .emlx file can be:
# 1. Plist XML with MessageData
# 2. Plain RFC822 format
# Both are handled automatically
```

---

## 📝 Files Modified

### 1. **`scamshot/core/email_convert.py`**
- ✅ Added `mbox_to_eml()` function
- ✅ Added `emlx_to_eml()` function
- ✅ Enhanced `validate_email_content()` to detect .mbox and .emlx
- ✅ Updated `convert_to_eml()` to handle new formats

### 2. **`api/app.py`**
- ✅ Updated supported extensions list
- ✅ Updated API documentation
- ✅ Updated `/api/info` endpoint format list

### 3. **`web/static/app.js`**
- ✅ Updated file validation to accept new formats
- ✅ Updated error messages

### 4. **`web/templates/index.html`**
- ✅ Updated file input `accept` attribute
- ✅ Updated upload hint text

### 5. **`scamshot/core/security.py`**
- ✅ Added validation for .mbox and .emlx formats
- ✅ Added file signature checks

---

## 🎯 Usage

### Uploading Files:

**Web Interface:**
- Select files with extensions: `.eml`, `.txt`, `.msg`, `.mbox`, `.mboxrd`, `.mboxcl`, `.emlx`
- All formats are automatically detected and converted

**API:**
```bash
# Upload .mbox file
curl -X POST "http://localhost:8000/analyze_file" \
  -F "file=@mailbox.mbox"

# Upload .emlx file
curl -X POST "http://localhost:8000/analyze_file" \
  -F "file=@email.emlx"
```

---

## ⚠️ Limitations & Notes

### .mbox Format:
- ✅ Extracts **first email** from mailbox file
- ⚠️ If mailbox contains multiple emails, only the first is analyzed
- 💡 **Future Enhancement:** Could add support for analyzing all emails in a mailbox file

### .emlx Format:
- ✅ Supports both plist XML and RFC822 formats
- ⚠️ Some complex plist structures may not be fully parsed
- ✅ Falls back to RFC822 detection if plist parsing fails

### .pst Format (Not Yet Supported):
- ❌ **.pst** (Outlook Personal Storage Table) - **Not supported**
- **Reason:** Requires complex OLE2 parsing and additional libraries
- **Alternative:** Export emails from Outlook as .msg or .eml files
- **Future:** Could add support with `pypff` or `libpff` libraries

### .ost Format (Not Yet Supported):
- ❌ **.ost** (Outlook Offline Storage Table) - **Not supported**
- **Reason:** Similar complexity to .pst files
- **Alternative:** Export emails from Outlook as .msg or .eml files

---

## 🔮 Future Enhancements

### Potential Additions:

1. **Full .mbox Support**
   - Analyze all emails in mailbox file
   - Bulk analysis from single .mbox file
   - Folder structure preservation

2. **.pst Support** (Complex)
   - Requires `pypff` or `libpff` library
   - Full Outlook mailbox parsing
   - Folder structure and metadata

3. **.ost Support** (Complex)
   - Similar to .pst
   - Offline mailbox parsing

4. **.mbx Support**
   - Another mailbox format variant
   - Similar to .mbox

---

## ✅ Testing

**Test Cases:**
1. ✅ Upload .mbox file → Should extract first email
2. ✅ Upload .emlx file → Should parse Apple Mail format
3. ✅ Upload .mboxrd file → Should handle Return Delimiters variant
4. ✅ Upload .mboxcl file → Should handle Content-Length variant
5. ✅ Invalid format → Should return clear error message

---

## 📊 Format Comparison

| Format | Multiple Emails | Folder Structure | Cross-Platform | Status |
|--------|----------------|------------------|----------------|--------|
| **.eml** | ❌ No | ❌ No | ✅ Excellent | ✅ Supported |
| **.txt** | ❌ No | ❌ No | ✅ Excellent | ✅ Supported |
| **.msg** | ❌ No | ❌ No | ⚠️ Outlook only | ✅ Supported |
| **.mbox** | ✅ Yes | ⚠️ Limited | ✅ Good | ✅ Supported (first email) |
| **.emlx** | ❌ No | ❌ No | ⚠️ macOS/Apple | ✅ Supported |
| **.pst** | ✅ Yes | ✅ Yes | ❌ Outlook only | ❌ Not supported |
| **.ost** | ✅ Yes | ✅ Yes | ❌ Outlook only | ❌ Not supported |

---

## 🎉 Summary

**Before:**
- ✅ .eml, .txt, .msg

**After:**
- ✅ .eml, .txt, .msg
- ✅ **.mbox, .mboxrd, .mboxcl** (Unix mailbox formats)
- ✅ **.emlx** (Apple Mail format)

**Total:** **7 email formats** now supported! 🎉

---

**Last Updated:** 2026-01-21  
**Status:** ✅ Complete - Added .mbox and .emlx format support
