@echo off
REM MCP Server Collector - Windows Startup Script
setlocal

set SCRIPT_DIR=%~dp0
set CONFIG=%1
if "%CONFIG%"=="" set CONFIG=%SCRIPT_DIR%config.yaml
if "%LOG_LEVEL%"=="" set LOG_LEVEL=info
if "%LOG_FORMAT%"=="" set LOG_FORMAT=json

if not exist "%CONFIG%" (
    echo Error: Config file not found: %CONFIG%
    echo Usage: %0 [config.yaml]
    exit /b 1
)

echo Starting MCP Server Collector...
echo   Config:    %CONFIG%
echo   Log Level: %LOG_LEVEL%
echo   Log Format: %LOG_FORMAT%

"%SCRIPT_DIR%mcp-server.exe" --config "%CONFIG%" --log-level "%LOG_LEVEL%" --log-format "%LOG_FORMAT%"
