# ScamShot Testing Guide

## 🧪 Complete Testing Checklist

This guide helps you test all implemented features systematically.

---

## ✅ Week 1-2 Features

### 1. Dark Mode
**Steps:**
1. Open the application
2. Click the theme toggle button (🌙) in the header
3. Verify theme changes immediately
4. Reload the page - verify theme persists
5. Check all UI elements have proper colors in dark mode

**Expected Results:**
- Theme toggles smoothly
- Preference saved in localStorage
- All elements styled correctly
- Icons change (🌙 ↔️ ☀️)

---

### 2. Advanced Export Options
**Steps:**
1. Analyze an email
2. Wait for results to display
3. Click "PDF" button - verify PDF downloads
4. Click "JSON" button - verify JSON file downloads
5. Click "CSV" button - verify CSV file downloads

**Expected Results:**
- All export buttons visible
- Files download correctly
- Content matches analysis results
- File names are descriptive

---

### 3. Email Analysis History
**Steps:**
1. Analyze 2-3 emails
2. Click "History" in navigation
3. Verify history displays all analyses
4. Search by subject/sender
5. Filter by risk band
6. Filter by verdict
7. Click "Export" button
8. Click on a history entry

**Expected Results:**
- History shows all analyzed emails
- Search works correctly
- Filters work correctly
- Statistics display correctly
- Export generates CSV
- Entry click shows details (placeholder)

---

### 4. Keyboard Shortcuts
**Steps:**
1. Press `Ctrl+K` (or `Cmd+K` on Mac) - verify console log
2. Press `Ctrl+D` - verify dashboard opens
3. Press `Ctrl+N` - verify analyze section opens
4. Press `Ctrl+H` - verify history opens
5. Press `Ctrl+/` - verify help dialog shows
6. Press `Escape` while in search - verify clears

**Expected Results:**
- All shortcuts work
- Navigation works correctly
- Help dialog shows
- Search clears on Escape

---

### 5. OpenAPI Documentation
**Steps:**
1. Navigate to `http://localhost:8000/docs`
2. Verify Swagger UI loads
3. Navigate to `http://localhost:8000/redoc`
4. Verify ReDoc loads
5. Navigate to `http://localhost:8000/openapi.json`
6. Verify JSON schema loads

**Expected Results:**
- Swagger UI interactive and functional
- ReDoc displays correctly
- OpenAPI JSON is valid
- All endpoints documented

---

## ✅ Week 3-4 Features

### 1. Bulk Email Analysis
**Steps:**
1. Click "Upload File" tab
2. Select multiple email files (.eml, .txt, .msg)
3. Verify files display in selected files list
4. Click "Analyze X Email(s)" button
5. Verify progress bar appears
6. Verify results grid displays
7. Verify summary statistics show
8. Click on a result card

**Expected Results:**
- Multiple files can be selected
- Progress bar updates
- All emails analyzed
- Results display correctly
- Summary statistics accurate
- Click shows details (placeholder)

---

### 2. AI-Powered Threat Summarization
**Steps:**
1. Analyze an email
2. Verify AI summary box appears (if enabled)
3. Verify AI explanation section appears
4. Check reasoning chain displays
5. Check feature importance displays

**Expected Results:**
- AI summary box visible
- Explanation section appears
- Reasoning chain shows
- Feature importance listed
- Confidence score displayed

---

### 3. Interactive Visualization UI
**Steps:**
1. Analyze an email
2. Scroll to "Threat Visualization" section
3. Verify network graph placeholder shows
4. Verify timeline placeholder shows
5. Click "Export Network Graph" button
6. Click "Export Timeline" button

**Expected Results:**
- Visualization section appears
- Stats show (nodes, edges, events)
- Placeholders render
- Export buttons work (alerts for now)

---

### 4. Advanced Search & Filtering
**Steps:**
1. Analyze an email
2. Verify filters appear in results section
3. Type in search box
4. Select severity filter
5. Select type filter
6. Click "Clear Filters" button
7. Verify filter count updates

**Expected Results:**
- Filters visible in results
- Search filters results in real-time
- Severity filter works
- Type filter works
- Clear resets all filters
- Count shows filtered results

---

## ✅ Month 2 Features

### 1. Collaborative Threat Analysis
**Steps:**
1. Analyze an email
2. Click "Share" button in results
3. Verify collaboration panel opens
4. Click "Generate Share Link"
5. Verify link appears
6. Click "Copy" button
7. Add a comment
8. Click "Post Comment"
9. Verify comment appears

**Expected Results:**
- Share button visible
- Panel opens correctly
- Share link generates
- Copy works
- Comments can be added
- Comments display correctly

---

### 2. Customizable Dashboard Widgets
**Steps:**
1. Go to Dashboard section
2. Click "Customize" button
3. Verify edit mode activates
4. Drag a widget to reorder
5. Click "✕" to remove a widget
6. Click "+ Add" on available widget
7. Click "Save Layout" button
8. Reload page - verify layout persists

**Expected Results:**
- Edit mode toggles correctly
- Widgets can be dragged
- Widgets can be removed
- New widgets can be added
- Layout saves to localStorage
- Layout loads on reload

---

### 3. PWA Support
**Steps:**
1. Open browser DevTools (F12)
2. Go to Application tab
3. Check "Service Workers" - verify registered
4. Check "Manifest" - verify loads
5. Test offline mode (if possible)
6. Check install prompt (may appear in supported browsers)

**Expected Results:**
- Service worker registers
- Manifest loads correctly
- Offline assets cached
- Install prompt available (if supported)

---

### 4. Accessibility Improvements
**Steps:**
1. Tab through interface - verify focus indicators
2. Test keyboard navigation
3. Use screen reader (if available)
4. Check ARIA labels in DevTools
5. Test skip link (Tab on page load)
6. Test high contrast mode (system settings)

**Expected Results:**
- Focus indicators visible
- Keyboard navigation works
- ARIA labels present
- Skip link works
- High contrast mode works

---

## ✅ Month 3+ Features

### 1. SMTP Proxy
**Steps:**
1. Start the server
2. Call `GET /proxy/stats` - verify returns stats
3. Call `POST /proxy/start` with config - verify returns configuration
4. Call `POST /proxy/stop` - verify returns stopped status

**Expected Results:**
- Stats endpoint works
- Start endpoint configures proxy
- Stop endpoint works
- Returns proper JSON responses

**Note:** Full SMTP proxy testing requires:
- Running proxy server
- SMTP client to send emails
- Upstream SMTP server configured

---

### 2. Microsoft 365 Add-in
**Steps:**
1. Generate Add-in ID (GUID)
2. Update manifest.xml with ID and URLs
3. Host files on HTTPS server
4. Sideload in Outlook (File → Manage Add-ins)
5. Open Outlook
6. Open an email
7. Click "Analyze Email" in ribbon
8. Verify task pane opens
9. Verify analysis runs
10. Verify results display

**Expected Results:**
- Add-in loads in Outlook
- Task pane opens
- Email analyzed
- Results display correctly

**Note:** Requires Outlook and proper hosting setup

---

### 3. Google Workspace Add-on
**Steps:**
1. Create Apps Script project
2. Copy Code.gs and appsscript.json
3. Enable Gmail API
4. Deploy as add-on
5. Open Gmail
6. Open an email
7. Verify contextual card appears
8. Verify analysis runs
9. Verify results display

**Expected Results:**
- Add-on installs
- Contextual card shows
- Email analyzed
- Results display correctly

**Note:** Requires Gmail and Apps Script setup

---

## 🐛 Common Issues & Solutions

### Issue: Dark mode doesn't persist
**Solution:** Clear browser cache, check localStorage

### Issue: Export buttons don't work
**Solution:** Check browser console for errors, verify JavaScript loaded

### Issue: History not showing
**Solution:** Analyze some emails first, check `/history` endpoint

### Issue: PWA not installing
**Solution:** Check HTTPS, verify manifest.json accessible, check service worker

### Issue: Bulk analysis stuck
**Solution:** Check network tab, verify `/analyze/batch` endpoint works

### Issue: Dashboard widgets not saving
**Solution:** Check browser localStorage, clear and retry

---

## 📊 API Endpoint Testing

### Test History Endpoints
```bash
# Get history
curl http://localhost:8000/history

# Search history
curl http://localhost:8000/history?search=phishing

# Filter by risk
curl http://localhost:8000/history?risk_band=high

# Get stats
curl http://localhost:8000/history/stats
```

### Test Export Endpoints
```bash
# Export JSON
curl -X POST http://localhost:8000/export/json \
  -H "Content-Type: application/json" \
  -d '{"raw_email": "From: test@example.com\nSubject: Test\n\nBody"}'

# Export CSV
curl -X POST http://localhost:8000/export/csv \
  -H "Content-Type: application/json" \
  -d '{"raw_email": "From: test@example.com\nSubject: Test\n\nBody"}'
```

### Test Proxy Endpoints
```bash
# Get proxy stats
curl http://localhost:8000/proxy/stats

# Start proxy
curl -X POST http://localhost:8000/proxy/start?listen_port=2525

# Stop proxy
curl -X POST http://localhost:8000/proxy/stop
```

---

## ✅ Verification Checklist

- [ ] All Week 1-2 features work
- [ ] All Week 3-4 features work
- [ ] All Month 2 features work
- [ ] All Month 3+ features work
- [ ] No console errors
- [ ] No 500 errors
- [ ] All API endpoints return valid JSON
- [ ] UI is responsive
- [ ] Dark mode works
- [ ] PWA installs (if supported)
- [ ] Accessibility features work

---

## 🚀 Production Readiness Checklist

- [ ] All features tested
- [ ] Error handling works
- [ ] Logging configured
- [ ] API keys configured
- [ ] Environment variables set
- [ ] HTTPS configured (for PWA)
- [ ] CORS configured
- [ ] Rate limiting enabled
- [ ] Security headers set
- [ ] Backup configured
- [ ] Monitoring set up

---

## 📝 Next Steps After Testing

1. **Fix Issues**: Address any bugs found during testing
2. **Performance**: Optimize slow endpoints
3. **Documentation**: Update user documentation
4. **Deployment**: Deploy to production environment
5. **Monitoring**: Set up monitoring and alerts
6. **User Feedback**: Collect user feedback

---

## 🎉 Success Criteria

All features are working correctly when:
- ✅ All UI interactions work
- ✅ All API endpoints return correct responses
- ✅ No JavaScript errors in console
- ✅ No Python errors in logs
- ✅ All exports work
- ✅ All features are accessible
- ✅ PWA installs and works offline
- ✅ Add-ins load and function (when configured)

---

**Ready for comprehensive testing!** 🧪
