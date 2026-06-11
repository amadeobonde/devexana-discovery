@echo off
REM Easy run: read-only domain discovery (no admin needed). Pass -LogPath to save JSON.
powershell -ExecutionPolicy Bypass -File "%~dp0Invoke-DevexanaDiscovery.ps1" %*
