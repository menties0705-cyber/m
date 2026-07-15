@echo off
TITLE SmartBooking SaaS Server
COLOR 0B

echo ======================================================
echo   SmartBooking - Neural Core Backend Start
echo ======================================================
echo.

:: 1. In Projektordner wechseln
cd /d "%~dp0"
echo Verzeichnis: %cd%

:: 2. Venv checken (optional)
if exist venv\Scripts\activate (
    echo Virtuelle Umgebung gefunden. Aktiviere...
    call venv\Scripts\activate
) else (
    echo Keine Venv gefunden. Nutze System-Python.
)

:: 3. Requirements checken
echo Prüfe Bibliotheken...
pip install -r requirements.txt --quiet

:: 4. Browser automatisch öffnen (nach kurzem Delay)
echo Öffne Browser...
start http://127.0.0.1:5001

:: 5. Starten
echo Starte Flask App auf http://127.0.0.1:5001 ...
echo.
python app.py

:: 6. Fehler halten
if %errorlevel% neq 0 (
    echo.
    echo !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
    echo   DER SERVER IST ABGESTÜRZT ODER NICHT GESTARTET!
    echo !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
    pause
)

pause
