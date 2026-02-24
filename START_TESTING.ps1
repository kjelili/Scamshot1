# ScamShot Testing Helper Script
# This starts the server for testing

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "ScamShot Testing Helper" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Starting ScamShot server..." -ForegroundColor Yellow
Write-Host ""
Write-Host "After server starts:" -ForegroundColor Green
Write-Host "  1. Open browser: http://localhost:8000" -ForegroundColor White
Write-Host "  2. Test features (see HOW_TO_TEST.md)" -ForegroundColor White
Write-Host ""
Write-Host "Press Ctrl+C to stop the server" -ForegroundColor Yellow
Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Change to script directory
Set-Location $PSScriptRoot

# Start server
python -m uvicorn api.app:app --reload --host 127.0.0.1 --port 8000
