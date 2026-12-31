@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe goto first
.venv\Scripts\python scripts\prepare_bots.py
if errorlevel 1 goto end
echo NiFi is loading the files. Waiting three minutes...
timeout /t 180 /nobreak >nul
.venv\Scripts\python scripts\check_counts.py
.venv\Scripts\python scripts\investigate.py
goto end
:first
echo Run start.cmd first.
:end
pause
