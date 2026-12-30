@echo off
rem Stop the SIEM simulator. Your data is kept. To wipe it and start fresh, run: docker compose down -v
setlocal
cd /d "%~dp0"
title SIEM simulator - stop

echo(
echo   Stopping the simulator...
docker compose down
echo(
echo   Stopped. Run start.bat to bring it back up.
echo(
pause
