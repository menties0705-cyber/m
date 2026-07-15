@echo off
TITLE SmartBooking – Windows Auto-Start Einrichten
COLOR 0B

echo ======================================================
echo   SmartBooking – Auto-Start Einrichtung
echo ======================================================
echo.
echo Dieser Assistent richtet SmartBooking so ein, dass es
echo automatisch beim Windows-Start im Hintergrund laeuft.
echo.
echo  Projektpfad: %~dp0
echo.

:: Pruefen ob als Admin ausgefuehrt
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo FEHLER: Bitte als Administrator ausfuehren!
    echo Rechtsklick auf diese Datei -> "Als Administrator ausfuehren"
    echo.
    pause
    exit /b 1
)

:: VBScript-Pfad (fuehrt Flask ohne Konsolenfenster aus)
set SCRIPT_PATH=%~dp0start_silent.vbs

:: Pruefen ob VBScript existiert
if not exist "%SCRIPT_PATH%" (
    echo FEHLER: start_silent.vbs nicht gefunden!
    pause
    exit /b 1
)

echo Registriere Task im Windows Task Scheduler...
echo.

:: Alten Task entfernen (falls vorhanden)
schtasks /delete /tn "SmartBooking_Server" /f >nul 2>&1

:: Neuen Task erstellen: beim Windows-Login starten, mit hoechster Berechtigung
schtasks /create ^
    /tn "SmartBooking_Server" ^
    /tr "wscript.exe \"%SCRIPT_PATH%\"" ^
    /sc ONLOGON ^
    /rl HIGHEST ^
    /delay 0000:30 ^
    /f

if %errorlevel% equ 0 (
    echo.
    echo ======================================================
    echo   ERFOLG! Auto-Start wurde eingerichtet.
    echo ======================================================
    echo.
    echo SmartBooking startet jetzt automatisch:
    echo  - Beim naechsten Windows-Login
    echo  - Komplett im Hintergrund (kein Fenster)
    echo  - E-Mails werden alle 2 Minuten automatisch geprueft
    echo.
    echo Um den Auto-Start zu entfernen:
    echo  schtasks /delete /tn "SmartBooking_Server" /f
    echo.
    
    :: Jetzt sofort starten (optional)
    set /p STARTJETZT="Jetzt sofort starten? (j/n): "
    if /i "%STARTJETZT%"=="j" (
        echo Starte SmartBooking...
        wscript.exe "%SCRIPT_PATH%"
        echo SmartBooking laeuft jetzt im Hintergrund.
        echo Dashboard: http://127.0.0.1:5001
    )
) else (
    echo.
    echo FEHLER: Task konnte nicht erstellt werden.
    echo Bitte als Administrator ausfuehren.
)

echo.
pause
