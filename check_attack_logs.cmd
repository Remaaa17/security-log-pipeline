@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe goto first
.venv\Scripts\python scripts\prepare_bots.py --sizes
if errorlevel 1 goto end
.venv\Scripts\python scripts\prepare_bots.py --inspect
goto end
:first
echo Run start.cmd first.
:end
pause
