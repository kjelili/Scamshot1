# ScamShot Deployment Checklist

## 🚀 Pre-Deployment Checklist

### 1. Environment Configuration ✅
- [ ] Copy `env_example.txt` to `.env`
- [ ] Set all required API keys:
  - [ ] `OPENAI_API_KEY` (for AI features)
  - [ ] `VIRUSTOTAL_API_KEY` (for threat intelligence)
  - [ ] `ABUSEIPDB_API_KEY` (for threat intelligence)
  - [ ] `SCAMSHOT_API_KEY` (if API key auth enabled)
- [ ] Configure `SCAMSHOT_API_KEY_REQUIRED` (true/false)
- [ ] Set `ALLOWED_ORIGINS` for CORS
- [ ] Configure other environment variables

### 2. Dependencies ✅
- [ ] Run `pip install -r requirements.txt`
- [ ] Verify all packages install successfully
- [ ] Check for version conflicts

### 3. Code Quality ✅
- [ ] All Python code compiles (`python -m py_compile api/app.py`)
- [ ] No syntax errors
- [ ] No obvious bugs
- [ ] All features implemented

### 4. Static Files ✅
- [ ] All CSS files present
- [ ] All JavaScript files present
- [ ] All HTML templates present
- [ ] Manifest.json present
- [ ] Service worker present
- [ ] Icons present (for PWA)

---

## 🔧 Production Configuration

### 1. Server Setup
```bash
# Install dependencies
pip install -r requirements.txt

# Install production server
pip install gunicorn uvicorn

# Set environment variables
export SCAMSHOT_API_KEY_REQUIRED=true
export OPENAI_API_KEY=your_key_here
# ... other env vars
```

### 2. Run Production Server
```bash
# Option 1: Direct Uvicorn (for testing)
uvicorn api.app:app --host 0.0.0.0 --port 8000

# Option 2: Gunicorn + Uvicorn (recommended)
gunicorn api.app:app -w 4 -k uvicorn.workers.UvicornWorker --bind 0.0.0.0:8000

# Option 3: With SSL/TLS
gunicorn api.app:app -w 4 -k uvicorn.workers.UvicornWorker \
  --bind 0.0.0.0:8000 \
  --certfile /path/to/cert.pem \
  --keyfile /path/to/key.pem
```

### 3. Nginx Configuration (Optional)
```nginx
server {
    listen 80;
    server_name your-domain.com;
    
    # Redirect to HTTPS
    return 301 https://$server_name$request_uri;
}

server {
    listen 443 ssl http2;
    server_name your-domain.com;
    
    ssl_certificate /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;
    
    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
    
    # Serve static files directly (optional)
    location /static/ {
        alias /path/to/web/static/;
        expires 1y;
        add_header Cache-Control "public, immutable";
    }
}
```

---

## 📋 Feature-Specific Deployment

### PWA Deployment
- [ ] Host on HTTPS (required for PWA)
- [ ] Manifest.json accessible at `/static/manifest.json`
- [ ] Service worker accessible at `/static/service-worker.js`
- [ ] Icons hosted and accessible
- [ ] Test installation in supported browsers

### Microsoft 365 Add-in
- [ ] Host add-in files on HTTPS server
- [ ] Update manifest.xml with:
  - [ ] Add-in ID (GUID)
  - [ ] Your domain URLs
  - [ ] Icon URLs
- [ ] Configure CORS headers
- [ ] Test sideloading in Outlook

### Google Workspace Add-on
- [ ] Create Apps Script project
- [ ] Copy Code.gs and appsscript.json
- [ ] Enable Gmail API
- [ ] Configure OAuth consent screen
- [ ] Deploy as add-on
- [ ] Test installation in Gmail

### SMTP Proxy
- [ ] Configure upstream SMTP server
- [ ] Set firewall rules for SMTP port (default: 2525)
- [ ] Run proxy as background service
- [ ] Configure email clients to use proxy
- [ ] Monitor proxy logs
- [ ] Set up alerts for blocked emails

---

## 🔒 Security Checklist

- [ ] API key authentication enabled (if needed)
- [ ] CORS properly configured
- [ ] Rate limiting enabled
- [ ] Security headers set
- [ ] HTTPS enabled (for production)
- [ ] API keys stored securely (environment variables)
- [ ] No sensitive data in code
- [ ] Input validation enabled
- [ ] SQL injection protection (if using database)
- [ ] XSS protection enabled

---

## 📊 Monitoring & Logging

### Logging
- [ ] Configure logging level
- [ ] Set up log rotation
- [ ] Monitor error logs
- [ ] Set up alerts for critical errors

### Monitoring
- [ ] Monitor API response times
- [ ] Monitor error rates
- [ ] Monitor server resources (CPU, memory)
- [ ] Set up uptime monitoring
- [ ] Track feature usage

---

## 🧪 Post-Deployment Testing

### 1. Basic Functionality
- [ ] Homepage loads
- [ ] Can analyze email
- [ ] Results display correctly
- [ ] Export functions work
- [ ] History works
- [ ] Dashboard loads

### 2. API Endpoints
- [ ] `/health` returns OK
- [ ] `/api/info` returns version
- [ ] `/docs` loads Swagger UI
- [ ] `/analyze` endpoint works
- [ ] `/history` endpoint works
- [ ] `/export/*` endpoints work

### 3. Features
- [ ] Dark mode works
- [ ] Keyboard shortcuts work
- [ ] Bulk analysis works
- [ ] Collaboration features work
- [ ] Dashboard customization works
- [ ] PWA installs (if supported)

---

## 🔄 Maintenance

### Regular Tasks
- [ ] Update dependencies regularly
- [ ] Review and rotate API keys
- [ ] Monitor error logs
- [ ] Backup data regularly
- [ ] Update documentation

### Updates
- [ ] Test updates in staging
- [ ] Deploy during low-traffic periods
- [ ] Monitor after deployment
- [ ] Rollback plan ready

---

## 📝 Deployment Steps

1. **Prepare Environment**
   ```bash
   # Clone/copy code to server
   # Install dependencies
   pip install -r requirements.txt
   ```

2. **Configure Environment**
   ```bash
   # Copy and edit .env file
   cp env_example.txt .env
   # Edit .env with your values
   ```

3. **Test Locally**
   ```bash
   # Run local server
   uvicorn api.app:app --reload --host 127.0.0.1 --port 8000
   # Test all features
   ```

4. **Deploy to Production**
   ```bash
   # Start production server
   gunicorn api.app:app -w 4 -k uvicorn.workers.UvicornWorker \
     --bind 0.0.0.0:8000 \
     --access-logfile - \
     --error-logfile -
   ```

5. **Configure Reverse Proxy** (if using Nginx)
   ```bash
   # Update Nginx config
   # Reload Nginx
   sudo nginx -t
   sudo nginx -s reload
   ```

6. **Verify Deployment**
   - [ ] Visit homepage
   - [ ] Test analysis
   - [ ] Check API docs
   - [ ] Verify all features work

---

## ✅ Deployment Complete!

Once all checkboxes are complete, your ScamShot application is ready for production use! 🚀

---

## 🆘 Troubleshooting

### Server Won't Start
- Check port availability
- Check environment variables
- Check Python version
- Review error logs

### Features Not Working
- Check browser console
- Check server logs
- Verify API endpoints
- Check CORS configuration

### PWA Not Installing
- Verify HTTPS
- Check manifest.json
- Check service worker
- Verify icons accessible

---

## 📞 Support

For issues or questions:
- Check documentation files
- Review API documentation at `/docs`
- Check error logs
- Review implementation guides

---

**Ready for deployment!** 🚀
