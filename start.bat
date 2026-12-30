@echo off
rem SIEM simulator launcher for Windows. Double-click this file (or its Desktop shortcut) to start the
rem stack and open the console. Run scripts\Install-Desktop-Shortcut.ps1 once to get a Desktop/Start-menu icon.
setlocal
cd /d "%~dp0"
title SIEM simulator

echo(
echo   SIEM simulator
echo   ==============
echo(

where docker >nul 2>&1
if errorlevel 1 (
    echo   Docker was not found. Install Docker Desktop from
    echo   https://www.docker.com/products/docker-desktop/ then run this again.
    echo(
    pause
    exit /b 1
)

docker info >nul 2>&1
if errorlevel 1 (
    echo   Docker Desktop is not running. Start Docker Desktop, wait until it
    echo   says "running", then run this again.
    echo(
    pause
    exit /b 1
)

echo   Starting the simulator. The first run builds the images and can take several minutes...
echo(
docker compose up -d --build
if errorlevel 1 (
    echo(
    echo   The stack did not start. The output above says why.
    echo(
    pause
    exit /b 1
)

echo(
echo   Waiting for the console to answer...
powershell -NoProfile -Command "for ($i=0; $i -lt 90; $i++) { try { if ((Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 http://localhost:8080/healthz).StatusCode -eq 200) { exit 0 } } catch { } Start-Sleep -Seconds 2 }; exit 1"
if errorlevel 1 (
    echo   Not up yet - it may still be starting. Open http://localhost:8080 in a minute.
) else (
    echo   Console is up.
)

start "" http://localhost:8080

echo(
echo   Console:  http://localhost:8080   ^(opening in your browser^)
echo   Splunk:   http://localhost:8000   ^(Splunk Free signs you in automatically^)
echo(
echo   The simulator keeps running in Docker after you close this window.
echo   To stop it later, run stop.bat  ^(or: docker compose down^)
echo(
pause
