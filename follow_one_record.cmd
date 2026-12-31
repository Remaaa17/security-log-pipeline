@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe goto first
.venv\Scripts\python scripts\trace_record.py
goto end
:first
echo Run start.cmd first.
:end
pause
