# Google Workspace Add-on for ScamShot

This directory contains the Google Workspace (Gmail) Add-on for ScamShot.

## Files

- `Code.gs` - Google Apps Script code
- `appsscript.json` - Add-on manifest
- `README.md` - This file

## Setup Instructions

1. **Create Apps Script Project**:
   - Go to https://script.google.com
   - Create new project
   - Copy `Code.gs` and `appsscript.json` content

2. **Update Configuration**:
   - Replace `https://your-domain.com` with your actual domain
   - Update logo URL and icon URLs

3. **Enable Gmail API**:
   - In Apps Script editor: Resources → Cloud Platform project
   - Enable Gmail API
   - Configure OAuth consent screen

4. **Deploy as Add-on**:
   - Publish → Deploy as add-on
   - Configure add-on settings
   - Install for users/organization

5. **Test**:
   - Open Gmail
   - Open an email
   - Look for ScamShot add-on in sidebar

## Development

1. **Edit in Script Editor**:
   - https://script.google.com
   - Make changes
   - Save (Ctrl+S or Cmd+S)

2. **Test in Gmail**:
   - Install test deployment
   - Open Gmail
   - Open email to see add-on

3. **View Logs**:
   - In Script Editor: View → Execution log
   - Check for errors

## API Integration

The add-on calls the ScamShot API at `/analyze` endpoint:
- Endpoint: `https://your-domain.com/analyze`
- Method: POST
- Body: `{"raw_email": "..."}`
- Returns: Analysis report with risk score, verdict, indicators

## Permissions

Required OAuth scopes:
- `gmail.readonly` - Read email content
- `gmail.modify` - Modify email (for future features)
- `script.container.ui` - Show UI in Gmail

## Notes

- Requires Apps Script project
- Must enable Gmail API
- Requires OAuth consent screen configuration
- API endpoint must be publicly accessible
- Should implement proper error handling
- Rate limiting should be considered
