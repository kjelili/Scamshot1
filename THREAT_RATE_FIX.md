# Threat Rate NaN% Fix

## Issue
The threat rate percentage was showing "NaN%" in the dashboard instead of calculating correctly.

## Root Cause
The frontend JavaScript was trying to access `data.total_threats_detected`, but the API response returns `threats_detected`. This field name mismatch caused `undefined` to be used in the calculation, resulting in `NaN` when performing arithmetic operations.

Additionally, there was no proper type conversion or null checking, which could lead to NaN in edge cases.

## Solution
Fixed the `loadDashboard()` function in `web/static/app.js`:

1. **Fixed Field Name**: Changed from `data.total_threats_detected` to `data.threats_detected` (with fallback to `data.total_threats_detected` for backward compatibility)

2. **Added Type Conversion**: Explicitly convert values to integers using `parseInt()` to ensure numeric calculations

3. **Enhanced Validation**: Added proper checks for:
   - `isNaN()` checks before calculation
   - Zero division handling (already had this, but improved)
   - Default values of `0` for missing data

4. **Improved Error Handling**: Added fallback values in the catch block

## Code Changes

**Before:**
```javascript
const rate = data.total_analyzed > 0 ? ((data.total_threats_detected / data.total_analyzed) * 100).toFixed(1) : 0;
```

**After:**
```javascript
const totalAnalyzed = parseInt(data.total_analyzed) || 0;
const threatsDetected = parseInt(data.threats_detected) || parseInt(data.total_threats_detected) || 0;

let rate = 0;
if (totalAnalyzed > 0 && !isNaN(threatsDetected) && !isNaN(totalAnalyzed)) {
    rate = ((threatsDetected / totalAnalyzed) * 100).toFixed(1);
} else if (totalAnalyzed === 0) {
    rate = '0.0';
} else {
    rate = '0.0';
}
```

## Expected Behavior
- When 2 emails analyzed and 0 threats detected: Shows `0.0%` (not `NaN%`)
- When 10 emails analyzed and 3 threats detected: Shows `30.0%`
- When no emails analyzed: Shows `0.0%`
- When API data is missing: Shows `0.0%` (graceful degradation)

## Files Modified
1. `web/static/app.js` - Fixed `loadDashboard()` function

## Testing
After this fix, the threat rate should:
- ✅ Display correct percentage when both values are present
- ✅ Show `0.0%` when no threats are detected
- ✅ Show `0.0%` when no emails are analyzed
- ✅ Never display `NaN%`
