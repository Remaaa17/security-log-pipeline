@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe goto first
.venv\Scripts\python scripts\show_sources.py
goto end
:first
echo Run start.cmd first.
:end
pause
