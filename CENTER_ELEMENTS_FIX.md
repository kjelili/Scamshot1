# Center Elements Fix

## Issue
The "Analyze Your Email" heading and the "Upload File" / "Paste Email" buttons were left-aligned instead of centered.

## Solution
Added CSS centering styles to:

1. **`.section-title`**: Added `text-align: center;` to center the "Analyze Your Email" heading
2. **`.input-tabs`**: Added `justify-content: center;` to center the tab buttons container

## Code Changes

**File: `web/static/style.css`**

**Before:**
```css
.section-title {
    font-size: 1.5rem;
    font-weight: 700;
    margin-bottom: var(--spacing-lg);
    color: var(--text-primary);
}

.input-tabs {
    display: flex;
    gap: var(--spacing-sm);
    margin-bottom: var(--spacing-lg);
}
```

**After:**
```css
.section-title {
    font-size: 1.5rem;
    font-weight: 700;
    margin-bottom: var(--spacing-lg);
    color: var(--text-primary);
    text-align: center;
}

.input-tabs {
    display: flex;
    gap: var(--spacing-sm);
    margin-bottom: var(--spacing-lg);
    justify-content: center;
}
```

## Expected Result
After this fix:
- ✅ "Analyze Your Email" heading is centered
- ✅ "Upload File" and "Paste Email" buttons are centered horizontally
- ✅ Consistent alignment with other centered elements (drag & drop area, "Analyze Email" button)

## Files Modified
1. `web/static/style.css` - Added centering styles to `.section-title` and `.input-tabs`
