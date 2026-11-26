@echo off
title Sentinel AI Launcher
echo ========================================================
echo               Starting Sentinel AI
echo ========================================================
echo.
echo [1/2] Starting Vite Frontend Server...
cd /d "%~dp0sentinel-ai"
start "Sentinel AI - Vite Server" /min cmd /c "npm run dev"

echo [2/2] Launching Sentinel AI Native Desktop App...
timeout /t 3 /nobreak >nul
start "" "%~dp0sentinel-ai\src-tauri\target\debug\sentinel-ai.exe"

echo.
echo Sentinel AI is now running!
echo (To terminate, close the Sentinel AI application window).
