@echo off
echo ========================================
echo ScamShot Testing Helper
echo ========================================
echo.
echo This will start the ScamShot server for testing.
echo.
echo After server starts:
echo   1. Open browser: http://localhost:8000
echo   2. Test features as described in HOW_TO_TEST.md
echo.
echo Press Ctrl+C to stop the server
echo.
echo ========================================
echo.

cd /d "%~dp0"
python -m uvicorn api.app:app --reload --host 127.0.0.1 --port 8000

pause
