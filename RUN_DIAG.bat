@echo off
title Iran Direct Network Diagnostic Scanner v2.0
echo ============================================================
echo   Iran Direct Network Diagnostic Scanner (v2.0)
echo ============================================================
echo.
echo [!] Make sure your VPN / Proxy is turned OFF before running.
echo [!] Wait ~45-90 seconds until the report appears.
echo [!] No admin needed. No data is sent to any third party.
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0iran_net_diag.ps1"
