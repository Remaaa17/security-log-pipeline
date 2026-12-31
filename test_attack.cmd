@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe goto first
.venv\Scripts\python scripts\live_data.py --mode bruteforce --minutes 4
echo Waiting one minute for the last records...
timeout /t 60 /nobreak >nul
.venv\Scripts\python scripts\check_counts.py
goto end
:first
echo Run start.cmd first.
:end
pause
