@echo off
cd /d "%~dp0"

:: Venv aktivieren falls vorhanden
if exist venv\Scripts\activate (
    call venv\Scripts\activate
)

:: Requirements sicherstellen (inkl. APScheduler)
pip install -r requirements.txt --quiet

:: Flask starten (kein Browser, kein Pause)
python app.py
