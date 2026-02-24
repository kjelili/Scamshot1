# Standalone Deployment Guide

## Overview

ScamShot is now a **fully standalone application** that can be hosted on any domain without requiring Streamlit. The web interface is built with pure HTML/CSS/JavaScript and served by FastAPI.

## Architecture

- **Backend**: FastAPI (Python)
- **Frontend**: HTML/CSS/JavaScript (no framework dependencies)
- **Static Files**: Served by FastAPI from `/static`
- **Templates**: Served by FastAPI from `/templates`
- **API**: RESTful API endpoints for all functionality

## Quick Start

### 1. Install Dependencies

```powershell
pip install -r requirements.txt
```

### 2. Configure Environment

```powershell
# Copy example env file
cp env_example.txt .env

# Edit .env with your settings
# Key settings:
# - SCAMSHOT_API_KEY_REQUIRED=false (for testing)
# - SCAMSHOT_SAFE_BROWSING_API_KEY=your_key (optional)
```

### 3. Run the Server

```powershell
python -m uvicorn api.app:app --reload --host 0.0.0.0 --port 8000
```

### 4. Access the Interface

- **Web UI**: http://localhost:8000
- **API Docs**: http://localhost:8000/docs
- **Health Check**: http://localhost:8000/health

## Production Deployment

### Option 1: Direct FastAPI (Development)

```powershell
python -m uvicorn api.app:app --host 0.0.0.0 --port 8000
```

### Option 2: Gunicorn + Uvicorn Workers (Production)

```powershell
pip install gunicorn
gunicorn api.app:app -w 4 -k uvicorn.workers.UvicornWorker --bind 0.0.0.0:8000
```

### Option 3: Nginx Reverse Proxy (Recommended)

**Nginx Configuration** (`/etc/nginx/sites-available/scamshot`):

```nginx
server {
    listen 80;
    server_name your-domain.com;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # Static files (optional - can be served by Nginx directly)
    location /static {
        alias /path/to/scamshot/web/static;
        expires 30d;
    }
}
```

**Enable SSL with Let's Encrypt:**

```bash
sudo certbot --nginx -d your-domain.com
```

## File Structure

```
scamshot/
├── api/
│   ├── app.py              # FastAPI application
│   └── phase3_endpoints.py # Phase 3 API endpoints
├── web/
│   ├── templates/
│   │   └── index.html      # Main web interface
│   └── static/
│       ├── style.css       # Styling
│       └── app.js          # Application logic
├── scamshot/
│   └── core/               # Core modules
└── requirements.txt        # Dependencies
```

## API Endpoints

### Core Analysis
- `POST /analyze` - Analyze email
- `POST /analyze_file` - Analyze email file

### Phase 1 Features
- `POST /explain` - AI explainability
- `POST /visualize` - Threat visualization
- `POST /remediate` - Remediation suggestions

### Phase 2 Features
- `POST /community/share` - Share threat pattern
- `POST /community/check` - Check pattern
- `GET /community/feed` - Get threat feed
- `GET /rules/templates` - Rule templates
- `POST /forensics/analyze` - Forensics analysis
- `GET /integrations` - List integrations

### Phase 3 Features
- `POST /attribution/analyze` - Threat attribution
- `GET /attribution/campaigns` - List campaigns
- `GET /hunting/templates` - Hunting templates
- `POST /hunting/search-iocs` - Search IOCs
- `GET /compliance/report` - Compliance report
- `GET /compliance/frameworks` - List frameworks

## Environment Variables

Key environment variables (see `env_example.txt`):

```bash
# Security
SCAMSHOT_API_KEY_REQUIRED=false
SCAMSHOT_API_KEYS=your_api_key_here
SCAMSHOT_RATE_LIMIT_PER_MINUTE=60

# Features
SCAMSHOT_AI_ENABLED=false
SCAMSHOT_SAFE_BROWSING_API_KEY=your_key

# Server
HOST=0.0.0.0
PORT=8000
```

## Testing

```powershell
# Run all tests
python -m pytest

# Run specific test suite
python -m pytest tests/test_phase3_features.py -v

# Test API
curl http://localhost:8000/health
```

## Troubleshooting

### Static Files Not Loading
- Ensure `web/static` and `web/templates` directories exist
- Check file permissions
- Verify FastAPI can access the directories

### API Errors
- Check API key configuration
- Verify CORS settings
- Check rate limiting

### Import Errors
- Ensure all dependencies are installed: `pip install -r requirements.txt`
- Check Python path
- Verify module structure

## Security Considerations

1. **API Keys**: Use environment variables, never hardcode
2. **HTTPS**: Always use SSL/TLS in production
3. **Rate Limiting**: Configure appropriate limits
4. **CORS**: Restrict allowed origins in production
5. **Input Validation**: All inputs are validated and sanitized

## Performance

- **Static Files**: Cached by browser (30 days)
- **API Responses**: Fast, typically < 500ms
- **Concurrent Requests**: Handled by Uvicorn/Gunicorn workers

## Monitoring

- Health check: `GET /health`
- API docs: `GET /docs`
- Metrics: Add monitoring middleware as needed

## Backup & Recovery

- **Data**: Backup `data/` directory
- **Configuration**: Backup `.env` file
- **Logs**: Monitor application logs

## Support

For issues or questions:
1. Check logs: Application output
2. Test endpoints: Use `/docs` for API testing
3. Verify configuration: Check `.env` file

---

**Status**: ✅ **READY FOR PRODUCTION DEPLOYMENT**
