# Confidence Score Fix

## Issue
The confidence score was showing "N/A" in the analysis results UI.

## Root Cause
The frontend JavaScript was looking for `report.confidence`, but the `AnalysisReport` schema doesn't include a top-level `confidence` field. Instead, it has `confidence_scoring.overall_confidence`, which may or may not be populated.

## Solution
Added a `_calculate_confidence()` function in `api/app.py` that calculates a confidence score (0-100) based on:

1. **Number of indicators**: More indicators = higher confidence (if coherent)
2. **Severity of indicators**: Critical/high severity indicators boost confidence
3. **Weighted calculation**: Uses severity weights (critical=4.0, high=3.0, medium=2.0, low=1.0, info=0.5)
4. **Multiple high-severity boost**: 3+ critical/high indicators adds 10 points, 2+ adds 5 points
5. **Integration with existing scoring**: If `confidence_scoring.overall_confidence` exists, it averages with the calculated value

The function is called in all analysis endpoints:
- `/analyze`
- `/analyze_file`
- `/analyze_eml`

And the confidence is added to the response dictionary before returning.

## Frontend Update
Updated `web/static/app.js` to display confidence as a percentage:
- Before: `${report.confidence || 'N/A'}`
- After: `${report.confidence !== undefined ? report.confidence + '%' : 'N/A'}`

## Confidence Calculation Logic

```python
def _calculate_confidence(report: Any) -> int:
    # Base confidence from indicators count and severity
    # Weighted by severity importance
    # Boosted for multiple high-severity indicators
    # Integrated with existing confidence_scoring if available
    # Returns 0-100
```

## Testing
After this fix:
1. Confidence score should display as a percentage (e.g., "85%")
2. Confidence should reflect the strength and coherence of indicators
3. More indicators with higher severity = higher confidence
4. If confidence_scoring exists, it's averaged with calculated value

## Files Modified
1. `api/app.py` - Added `_calculate_confidence()` function and integrated it into all analysis endpoints
2. `web/static/app.js` - Updated confidence display to show percentage
