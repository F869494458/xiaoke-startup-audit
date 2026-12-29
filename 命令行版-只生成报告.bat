@echo off
rem Command-line version: read-only scan, writes a report folder on the desktop.
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Audit-Startup.ps1"
if errorlevel 1 pause
