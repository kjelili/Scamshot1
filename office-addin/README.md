# Microsoft 365 Add-in for ScamShot

This directory contains the Microsoft 365 Outlook Add-in for ScamShot.

## Files

- `manifest.xml` - Office Add-in manifest
- `taskpane.html` - Task pane HTML (to be created)
- `function-file.html` - Function file HTML (to be created)
- `README.md` - This file

## Setup Instructions

1. **Generate Add-in ID**:
   - Visit https://aka.ms/generateId
   - Generate a GUID and replace `YOUR-ADD-IN-ID-HERE` in manifest.xml

2. **Update URLs**:
   - Replace `https://your-domain.com` with your actual domain
   - Update icon URLs to point to your hosted icons

3. **Host Files**:
   - Host the add-in files on HTTPS server
   - Ensure CORS headers are properly configured

4. **Sideload Add-in**:
   - For Outlook Desktop: File → Manage Add-ins → My Add-ins → Add a Custom Add-in → Add from file
   - For Outlook Web: Settings → View all Outlook settings → Mail → Manage add-ins → My add-ins → Add a custom add-in → Add from file

5. **Deploy to Office Store** (optional):
   - Create app in Partner Center
   - Submit manifest for validation
   - Publish to Office Store

## Development

The add-in would integrate with the ScamShot API at `/analyze` endpoint to analyze emails in real-time.

## Notes

- Requires HTTPS for hosting
- Must configure proper CORS headers
- Icons need to be hosted and accessible
- Function file needs to implement Office.js API calls
