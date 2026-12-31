@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe python -m venv .venv
if not exist .venv\Scripts\python.exe goto nopython
.venv\Scripts\python -m pip install -q --disable-pip-version-check -r requirements.txt
if errorlevel 1 goto end
.venv\Scripts\python scripts\start.py
goto end
:nopython
echo Python was not found. Install Python 3.10 or newer, then try again.
:end
pause
