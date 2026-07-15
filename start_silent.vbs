' SmartBooking – Hintergrundstart (kein Konsolenfenster)
Dim WshShell
Set WshShell = CreateObject("WScript.Shell")

' Pfad dynamisch aus dem Skript-Verzeichnis ableiten
Dim scriptDir
scriptDir = Left(WScript.ScriptFullName, InStrRev(WScript.ScriptFullName, "\"))

' Flask unsichtbar im Hintergrund starten
WshShell.Run "cmd /c """ & scriptDir & "start_background.bat""", 0, False

Set WshShell = Nothing
