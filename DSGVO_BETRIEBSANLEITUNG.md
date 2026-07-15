# DSGVO-Betriebsanleitung

Stand: 19.06.2026

Diese Anleitung ergänzt die technischen Schutzmaßnahmen der Anwendung. Sie ersetzt keine individuelle Rechtsberatung.

## 1. Vor der Inbetriebnahme

- Verantwortlichen, ladungsfähige Anschrift und Datenschutzkontakt vollständig in den `LEGAL_*`-Variablen eintragen.
- Den eingerichteten Haupt-PC als lokales Mini-Rechenzentrum betreiben: Datenbank, Redis/Rate-Limiter, KI-Auswertung und Backups bleiben auf diesem Rechner oder im privaten lokalen Netzwerk.
- Melden sich mehrere Geräte mit demselben Account an, meldet jedes Gerät nur grobe lokale Leistungswerte. Das System markiert automatisch das aktive Gerät mit der höchsten Rechenleistung als Haupt-PC; eine manuelle Geräteauswahl wird lokal am Account gespeichert und fällt bei nicht erreichbarem Gerät auf die Automatik zurück.
- `LOCAL_ONLY_MODE=true` setzen. PostgreSQL, Redis und Ollama nur auf `localhost` oder im privaten lokalen Netzwerk betreiben.
- `OPENAI_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_CLIENT_ID` und `GOOGLE_CLIENT_SECRET` leer lassen. Keine `client_secret.json` bereitstellen.
- Hauptrechner mit BitLocker oder gleichwertiger vollständiger Datenträgerverschlüsselung schützen.
- Separate Benutzerkonten, starke Passwörter, automatische Bildschirmsperre, Firewall und aktuelle Sicherheitsupdates aktivieren.
- Backups verschlüsseln, Zugriff beschränken und Wiederherstellung regelmäßig testen.
- Auftragsverarbeitungsverträge und Datenschutzhinweise für Stripe sowie den gewählten E-Mail-Anbieter prüfen und dokumentieren.
- Verzeichnis der Verarbeitungstätigkeiten führen: Reservierungen, Betriebskonten, E-Mail-Verarbeitung, Abrechnung und Sicherheitsprotokolle.
- Prüfen, ob wegen Umfang, Art oder Risiko eine Datenschutz-Folgenabschätzung oder ein Datenschutzbeauftragter erforderlich ist.

## 2. Datenminimierung

- Nur Name, Kontakt, Termin, Personenzahl und tatsächlich notwendige Hinweise erfassen.
- Keine Ausweiskopien, Zahlungsdaten oder freien vertraulichen Informationen in Notizfelder eintragen.
- Angaben zu Allergien, Unverträglichkeiten oder besonderen Bedürfnissen nur freiwillig erfassen und nur verwenden, wenn sie zur Reservierung oder Vorbereitung des Restaurantbesuchs erforderlich sind.
- Mitarbeitenden nur die benötigte Rolle zuweisen und ausgeschiedene Mitarbeitende sofort entfernen.
- Speicherfrist unter Einstellungen begründen und möglichst kurz wählen. Standard sind 180 Tage; möglich sind 30 bis 1095 Tage.

## 2a. Zahlungssperre

- Sobald ein Abo nicht aktiv ist, dürfen Dashboard, Postfach-Automatik, öffentlicher Buchungslink, Kalender-/Buchungsbearbeitung und KI-Assistent nicht mehr für den laufenden Betrieb nutzbar sein.
- Die lokal gespeicherten Daten werden durch die Zahlungssperre nicht automatisch gelöscht.
- Notwendige Datenschutzfunktionen wie Auskunft, Export, Berichtigung, Löschung und Einschränkung bleiben möglich, soweit dies rechtlich zulässig ist.

## 3. Betroffenenanfragen

1. Anfrage dokumentieren und Identität angemessen prüfen.
2. Im Dashboard unter `Einstellungen > Datenschutz & Datenrechte` nach der exakten E-Mail-Adresse suchen.
3. Für Auskunft und Datenübertragbarkeit den Gastdaten-Export verwenden.
4. Fehler über `Daten berichtigen` korrigieren.
5. Bei einer Einschränkung `Verarbeitung einschränken` verwenden. Eingeschränkte Buchungen können nicht bestätigt, storniert oder eingecheckt werden.
6. Vor einer Löschung noch bestehende Reservierungen klären oder stornieren. Danach `LOESCHEN` eingeben und den Personenbezug entfernen.
7. Grundsätzlich innerhalb eines Monats antworten. Ablehnungen und gesetzliche Aufbewahrungsgründe dokumentieren.

## 4. Löschung und Aufbewahrung

- Der tägliche Datenschutzlauf anonymisiert abgelaufene Reservierungen nach der eingestellten Frist.
- Dabei werden Name, E-Mail-Adresse und Notizen entfernt. Termin, Personenzahl und Status bleiben ohne Personenbezug für Statistik erhalten.
- Sicherheitsprotokolle werden nach 365 Tagen gelöscht.
- Zahlungs- und Steuerunterlagen bei Stripe getrennt nach den gesetzlichen Aufbewahrungsfristen behandeln.
- Auch verschlüsselte Backups müssen ein dokumentiertes Lösch- und Überschreibkonzept haben.

## 5. Datenschutzvorfälle

1. System vom Netz trennen, Beweise sichern und Ursache eindämmen.
2. Betroffene Datenarten, Anzahl Personen, Zeitraum und Folgen dokumentieren.
3. Risiko für Betroffene bewerten.
4. Falls erforderlich, die zuständige Aufsichtsbehörde unverzüglich und möglichst binnen 72 Stunden informieren.
5. Bei hohem Risiko betroffene Personen verständlich informieren.
6. Ursache beheben, Schlüssel und Passwörter wechseln und Maßnahmen dokumentieren.

## 6. Regelmäßige Kontrolle

- Monatlich: Benutzerkonten, Rollen, fehlgeschlagene Anmeldungen und Updates prüfen.
- Vierteljährlich: Datenbestände, Löschfristen, Backups und Wiederherstellung prüfen.
- Jährlich: Datenschutzerklärung, Verarbeitungsverzeichnis, Verträge, technische Maßnahmen und Risikoanalyse aktualisieren.
- Nach jeder Funktionsänderung prüfen, ob neue Daten, Empfänger oder Zwecke hinzukommen.
