# Finale Kundenreife-Abnahme

Stand: 13.07.2026

Letzte volle lokale Pruefung: 13.07.2026.
Geprueft wurden der reine Restaurant-Kundenweg, das einheitliche Konto- und Zahlungsdesign, sichere Anmeldung und 2FA, die freie Wahl zwischen 14-Tage-Trial und direktem Abo mit E-Mail-Bestaetigung, Abo-Sperre, Restaurant-Onboarding, echte Tisch- und Raumzuordnung, Kinder/Kinderstuehle, verschluesselte Allergieangaben, Kalender und Absagen, mobile Kundensicht, lokale E-Mail-Verarbeitung, Betroffenenrechte sowie der vollstaendige Kundensicht-Audit gegen die laufende App.

Diese Datei ist die nachvollziehbare Abnahme-Matrix fuer den aktuellen lokalen Stand.
Sie ersetzt keine Rechtsberatung und keinen echten Live-Test mit echten Stripe-,
Domain- und E-Mail-Zugangsdaten.

## Kurzfazit

Lokal ist der Kundenweg stark geprueft und aktuell ohne Code-FAIL.
Der Live-Start bleibt blockiert, bis echte Produktionswerte, ein echter
Stripe-Checkout und ein echter IMAP/SMTP-Roundtrip erfolgreich nachgewiesen sind.

## Gesamtstatus

| Bereich | Status | Beweis |
| --- | --- | --- |
| Lokale Haupttests | PASS | `400 passed, 1 warning` im vollen lokalen Lauf `pytest test_app.py -q` am 13.07.2026 |
| Zusaetzlicher Testordner | PASS | `1 passed, 1 warning` fuer `python -m pytest tests -q` |
| Kundensicht-Audit | PASS | `CUSTOMER READINESS AUDIT PASSED`; Final-Gate startet die lokale App dafuer selbst |
| Kundensicht-E2E lokal | PASS | jetzt Pflichtcheck im Final-Gate mit eigenem App-Start: `scratch\browser_customer_test.py`; 58 bestanden, 0 fehlgeschlagen, 0 Warnungen |
| Routen-/Rechtepruefung | PASS | `VERIFICATION SUCCESSFULLY COMPLETED`; Superadmin, Kundenlogin, Dashboard und 403-Schutz geprueft |
| QR-Buchungslink | PASS | `SUCCESS: The local QR Code route is 100% operational` |
| Template-Syntax | PASS | `Verification complete. Errors found: 0` fuer alle Jinja-Templates |
| Statistik-Frontend | PASS | `PROOF SUCCESSFUL`; Statistik-Navigation, Filter, API-Aufruf und KPI-Karten geprueft |
| UX-/UI-Elemente | PASS | `ALL UX/UI ELEMENTS SUCCESSFULLY VERIFIED` |
| Konto- und Zahlungsdesign | PASS | Anmeldung, Registrierung, E-Mail-Bestaetigung, Passwort-Reset, 2FA, Checkout, Zahlungsstatus und Abo-Sperre verwenden das gemeinsame lokale Designsystem; Desktop 1440x900 und Mobil 390x844 ohne horizontale Ueberbreite geprueft |
| DSGVO-/Datenschutztests | PASS | gezielter Datenschutzlauf: `10 passed` |
| Lokale Verarbeitung + Abo-Sperre | PASS | eigener Final-Gate-Punkt: `14 passed`; Cloud-KI/externes Ollama/Google-Kalender blockiert, inaktive Abos gesperrt, Datenschutzexport bleibt erreichbar |
| Geraete / Haupt-PC | PASS | gezielter Alt-DB-/Geraetelauf: `5 passed`; voller Lauf prueft Haupt-PC, Automatik, Leistungsrang, manuelle Auswahl und Offline-Fallback |
| E-Mail-System lokal | PASS | `ALL AUTOMATED E-MAIL SYSTEM TESTS SUCCESSFULLY VERIFIED` |
| Lokaler E-Mail-Roundtrip | PASS | `VERIFICATION_RESULT=PASS` |
| Zahlungs-/Abo-Schutz | PASS | Stripe-/Billing-Schutztests bestanden; gesperrte Accounts erhalten 402 |
| Zahlungs-Negativschutz | PASS | `VERIFICATION_RESULT=PASS`; ungueltiger Plan, Payment-Success ohne Session und falsche Webhook-Signatur blockiert |
| Restaurant-Kundenfeatures | PASS | volle Suite: `400 passed`; Live-Kundensicht-Audit PASS inklusive sicherer Kontoidentitaet, E-Mail-Verifikation, 2FA, Restaurant-Onboarding, echten Tischen, Pflicht-Tischwahl, Kinderstuehlen, Allergiehinweisen, Absagen und Gegenterminen |
| v23 Feature-Matrix Gate | PASS | `V23_FEATURE_MATRIX_RESULT=PASS`; prueft Bericht, Implementierungsstellen und 30 fokussierte Featuretests |
| Tischwunsch Ecke + Gegentermin | PASS | `3 passed` gezielt; Wunsch "in der Ecke" waehlt geometrischen Ecktisch; voller 19-Uhr-Slot priorisiert 20:00 und naechsten Tag 19:00 |
| Kundenanforderungs-Abdeckung | PASS | `CUSTOMER_REQUIREMENT_COVERAGE_RESULT=PASS`; 19 lokale Pflicht-Gates, 18 v23-Punkte und Live-Blocker-Dokumentation geprueft |
| Lokale Ressourcen | PASS | keine externen `script`-, `link`- oder `img`-Asset-Tags; ZIP-Gate `ExternalAssetHitCount=0`; Superadmin-Chart lokal |
| Lokale KI-/Kalender-Guards | PASS | Cloud-KI, externe Ollama-URLs und Google-Kalender/OAuth sind im lokalen Datenschutzmodus blockiert |
| Deployment-ZIP | PASS | 43 Dateien, inklusive `LIVE_EXTERNAL_TEST_PACKET.md` und `generate_production_secrets.py`, keine `.env`, keine Tests, kein `scratch`, keine Secrets |
| Deployment-ZIP Runtime-Probe | PASS | ZIP isoliert entpackt; Pfade sicher; `app.py` aus Paket kompiliert; 8 Pflicht-Laufzeitdateien vorhanden |
| Secret-Helfer im ZIP | PASS | `SECRET_HELPER_ZIP_RESULT=PASS`; frisch entpacktes ZIP erstellt `.env.production` aus `.env.example`, erzeugt `FLASK_SECRET_KEY` und `ENCRYPTION_KEY`, gibt keine Secrets aus |
| Live-Abnahmeprotokoll | PASS lokal | `LIVE_ACCEPTANCE_PROTOCOL.md` ist im Deployment-Paket enthalten; echte Freigabe bleibt dort auf `nein`, bis externe Nachweise bestanden sind |
| Echter Stripe-Checkout | PENDING | braucht echten gehosteten Stripe-Abschluss |
| Echter IMAP/SMTP-Roundtrip | PENDING | braucht dediziertes Testpostfach |
| Produktionskonfiguration | PENDING | `.env.production` enthaelt noch Platzhalter |

Historische Final-Gate-Zusammenfassung vom 04.07.2026 20:46 Uhr:

- PASS: 20
- FAIL: 0
- PENDING: 3
- SKIPPED: 2
- Ergebnis: `FINAL_GATE_RESULT=PENDING`, ausschliesslich wegen externer Live-Nachweise.

## Gepruefter sichtbarer Kundenweg

Der umfassende lokale Kundensicht-Test ist jetzt Teil des Final-Gates. Der
Final-Gate startet die lokale App fuer diesen Pruefschritt selbst auf
`http://127.0.0.1:5001` und beendet den eigenen Testserver danach wieder:
58 bestanden, 0 fehlgeschlagen, 0 Warnungen.

| Schritt | Ergebnis |
| --- | --- |
| Plus-Checkout oeffnet | PASS |
| Lokaler Testkunde kann erstellt werden | PASS |
| Onboarding oeffnet nach Checkout | PASS |
| Admin-Passwort kann gesetzt werden | PASS |
| AVV/DSGVO-Schritt ist sichtbar und zustimmbar | PASS |
| Setup-Abschluss ohne AVV wird serverseitig blockiert | PASS |
| Google-Kalender kann optional uebersprungen werden | PASS |
| Oeffnungszeiten koennen gespeichert werden | PASS |
| Kapazitaet und Aufenthaltsdauer koennen gespeichert werden | PASS |
| Lokale KI-/Datenhoheit-Hinweise sind sichtbar | PASS |
| E-Mail-Schritt ist sichtbar | PASS |
| Dashboard wird nach Einrichtung erreicht | PASS |
| Haupt-PC wird im Dashboard angezeigt | PASS |
| Einstellungen sind erreichbar | PASS |
| Geraete-Liste zeigt Leistungsrang, beste Leistung, Kerne, RAM, Status und Haupt-PC | PASS |
| Mobile Geraete-Liste bricht nicht horizontal aus | PASS |
| Browser-JavaScript-Fehler | PASS, keine Fehler gefunden |
| Externe Asset-Ladevorgaenge in Templates | PASS |
| Externe KI-/Kalender-Aufrufe im Local-Only-Modus | PASS |
| Oeffentliche Gastbuchung ohne Datenschutzhaken wird abgelehnt | PASS |
| Oeffentliche Gastbuchung mit Datenschutzhaken wird lokal gespeichert | PASS |
| Datenschutz-Nachweis der Browserbuchung | PASS, Datenschutz-Zustimmung und Hinweisversion werden gespeichert |
| Logout und geschuetzte API nach Logout | PASS |
| Relogin mit neuem Passwort | PASS |

## Geraete und Haupt-PC

Anforderung: Alle angemeldeten Geraete sollen in den Einstellungen mit Leistung
angezeigt werden. Das System soll automatisch das beste aktive Geraet waehlen,
aber eine manuelle Auswahl erlauben.

Aktueller Nachweis:

- Browser-Einstellungen zeigen `Geraete & Haupt-PC`.
- Die Liste zeigt aktuelles Geraet, Leistung, Kerne, RAM, Aktiv-Status und
  letzte Aktivitaet.
- Die Liste zeigt einen Leistungsrang (`#1`, `#2`, ...), markiert `Beste Leistung`
  und kennzeichnet im Automatikmodus `Automatisch gewaehlt`.
- Die Automatik `Automatisch bestes Geraet` ist sichtbar.
- Browser-Mobilpruefung zeigt keine horizontale Ueberbreite.
- Das Final-Gate nutzt jetzt den kompletten Pytest-Einstieg `python -m pytest -q`,
  damit auch Sammel- und Konfigurationsfehler sichtbar werden.
- Der zusaetzliche Ordner `tests/` wird im Final-Gate separat mit
  `python -m pytest tests -q` geprueft.
- Der Routen-/Rechtepruefer prueft Superadmin-Login, Superadmin-Dashboard,
  Operator-API, Kundenlogin, Kundendashboard ohne Admin-Leakage und 403-Schutz
  fuer Kunden/anonyme Nutzer.
- Der Template-Syntax-Pruefer laeuft im Final-Gate und bricht bei ungueltigen
  Jinja-Templates ab.
- Der QR-Code-Endpunkt fuer oeffentliche Buchungslinks wird im Final-Gate als
  PNG-Antwort mit Nutzdaten geprueft.
- Die Statistik-Oberflaeche wird im Final-Gate auf Navigation, Zeitraumfilter,
  API-Aufruf und KPI-Karten geprueft.
- Der UX-Elemente-Pruefer kontrolliert Buchungsliste, Undo-Toast, Sync-Status,
  Quota-Anzeige, Theme-Schalter, Tastatur-Shortcuts, CSV-Export und Tooltips.
- Unit-Tests pruefen automatische Wahl des schnelleren Geraets.
- Unit-Tests pruefen manuelle Auswahl.
- Unit-Tests pruefen Rueckkehr zur Automatik.
- Unit-Tests pruefen Offline-Fallback: faellt ein manuell gewaehltes Geraet aus,
  uebernimmt automatisch das staerkste aktive Geraet.
- Unit-Tests pruefen, dass ein inaktives Geraet nicht neu als Haupt-PC gewaehlt
  werden kann.
- Unit-Test `test_legacy_sqlite_migration_adds_device_management_schema` simuliert
  eine alte SQLite-Datenbank ohne neue Geraetespalten und beweist, dass
  `main_device_mode`, `preferred_main_device_id`, `account_device` und alle
  Leistungs-Indizes nachgezogen werden.
- Template-Test verhindert unsichere Inline-Auswahl fuer einzelne Geraete.

Status: PASS.

## Live-Abnahmeprotokoll

Anforderung: Vor echtem Kundenbetrieb muss eindeutig dokumentiert sein, welche
externen Nachweise noch offen sind und wann die Live-Freigabe wirklich erteilt
werden darf.

Aktueller Nachweis:

- `LIVE_ACCEPTANCE_PROTOCOL.md` ist Pflichtbestandteil des Deployment-Pakets.
- Das Protokoll verlangt den vollen Final-Gate-Lauf mit Stripe- und
  E-Mail-Roundtrip-Flags.
- Es verlangt `verify_production_readiness.py --env-file .env.production`, Stripe-Plan-Zahlungen,
  gehosteten Stripe-Checkout und echten IMAP/SMTP-Roundtrip.
- Es fuehrt die rechtliche Freigabe fuer Datenschutzerklaerung, AVV, TOMs,
  Impressum, Stripe und E-Mail-Anbieter sichtbar als offen.
- Die Live-Freigabe steht bewusst auf `nein`.

Status: PASS lokal, Live-Freigabe weiterhin PENDING.

## Restaurant-Funktionsliste

| Punkt | Status | Nachweis |
| --- | --- | --- |
| 1 Trial oder direktes Abo | PASS | Registrierung bietet eine ausdrueckliche Wahl. Trial startet erst nach E-Mail-Bestaetigung fuer 14 Tage ohne Zahlung; direkter Abo-Start behaelt den gewaehlten Tarif bei, ueberspringt den Trial und fuehrt nach Bestaetigung zum Stripe-Checkout. Abgelaufener Trial blockiert die oeffentliche Buchung. |
| 2 Funktionen nach Abo-Abschluss | PASS | E-Mail-Verarbeitung prueft aktives Abo; Stripe-Webhook setzt `active`; Abo-Sperrtests bestanden |
| 3 E-Mail-Adresse falsch erkannt | PASS | Widget nutzt `check_dns=False`; Offline-DNS-Test bestanden |
| 4 Anmeldung / alte DB-Migration | PASS | echter Alt-SQLite-Migrationstest vorhanden; `account_device`, Haupt-PC-Spalten und Indizes werden nachgezogen |
| 5 Restaurant-Kalender | PASS lokal | Kalender zeigt Uhrzeit, echte Tischbezeichnung, Personen, Kinder/Kinderstuehle und wichtige Hinweise; Absagen werden als `Absage` markiert und durchgestrichen |
| 6 Reines Restaurantprodukt | PASS lokal | Registrierung, Onboarding, Einstellungen, Widget, Kalender und Antworttexte verwenden ausschliesslich Restaurantbegriffe; manipulierte andere Betriebstypen werden serverseitig abgelehnt |
| 7 Kinderabfrage | PASS | Widgetfeld `Davon Kinder`; `Booking.num_children`; DSGVO-Export/Loeschung/Antwortmail beruecksichtigt |
| 8 Restaurant-E-Mail-Antworten | PASS lokal | Antwortmail verwendet Reservierungs-, Gast- und Tischbegriffe und enthaelt den aktuellen Datenschutzhinweis mit gueltiger Speicherfrist |
| 9 Postfach-Sync zu Original-E-Mail | PASS lokal | Message-ID und Thread-ID werden gespeichert und im Detail angezeigt/kopierbar |
| 10 Tisch zuweisen | PASS | Manuelle Buchung und Kalenderbearbeitung speichern eine echte `table_id`; die Tischwahl ist Pflicht; Wunsch "in der Ecke" waehlt einen ausdruecklich markierten oder geometrischen Ecktisch |
| 11 Manuelle Kalenderbearbeitung | PASS | Kalender-Edit speichert Name, Personen, Kinder, Kinderstuehle, Allergieangaben mit Einwilligung, Zeit, Status, Notiz und Tisch |
| 12 Verbindung mehrerer E-Mails | PASS lokal | `email_thread_id` aus `References`, `In-Reply-To` oder Message-ID wird gespeichert |
| 13 Tischverwaltung | PASS API/Grundriss | Floorplan-Create/Update/Delete und Tabellenverwaltung laufen ohne Reload-Pflicht im API-Pfad |
| 14 KI-Kontext bei offenen Anfragen | PASS lokal | Bis zu 7 lokale Buchungen desselben Threads/Absenders werden in den Parser-Kontext geschrieben; gezielter Thread-Test bestanden |
| 15 Gegentermin vorschlagen | PASS | Widget und Textbuchung liefern 2-3 Alternativen; wenn 19:00 voll ist, werden 20:00 und der naechste passende Tag um 19:00 priorisiert |
| 16 Manuelle Antwort | PASS | `/api/bookings/<id>/manual-reply` und UI-Feld im Buchungsdetail; Test mit SMTP-Mock bestanden |
| 17 Standort fuer Wetter | PASS | `weather_location` wird lokal gespeichert und in Settings/Export geladen |
| 18 Wetter-Empfehlung Terrasse | PASS lokal | `/api/weather/recommendation` sperrt Terrassen-Tische bei Regenregel `block`; Test bestanden |

Gezielte Belege:

- `391 passed` fuer die komplette lokale Suite am 13.07.2026.
- `CUSTOMER READINESS AUDIT PASSED` fuer den vollstaendigen Restaurant-Kundenweg gegen die laufende App am 13.07.2026.
- Mobile Browserpruefung bestaetigt Restaurant-Widget, Speicherfrist `180 Tagen`, Absage-Markierung, Durchstreichung, echte Tischbezeichnung und Reservierungsdetails ohne horizontalen Ueberlauf.
- Die frueheren Matrix- und Browserlaeufe bleiben im Versionsverlauf als historische Zusatznachweise erhalten.

## Kundenanforderungs-Abdeckung

Anforderung: Der Kundenweg und die 18 besprochenen Punkte duerfen nicht nur
einzeln gruen sein, sondern muessen im Abschlusslauf sichtbar abgedeckt werden.

Aktueller Nachweis:

- Der zentrale Final-Gate-Pruefer enthaelt einen eigenen
  `Customer requirement coverage audit`.
- Dieser Audit verlangt sichtbare PASS-Nachweise fuer Haupttests,
  Kundensicht-Audit, Browser-E2E, Routen-/Rechtepruefung, QR-Buchungslink,
  Template-Syntax, Statistik-UI, UX-Elemente, E-Mail-System, lokalen
  E-Mail-Roundtrip, v23-Matrix, Zahlungsschutz, lokale Verarbeitung,
  Sicherheit, Deployment-ZIP und ZIP-Runtime-Probe.
- Er akzeptiert offene Punkte nur fuer echte externe Live-Nachweise:
  Stripe-Plan-Zahlungen, gehosteter Stripe-Checkout, echter IMAP/SMTP-
  Roundtrip und echte Produktionskonfiguration.
- Er prueft, dass diese offenen Punkte im Go-Live-Prozess und im
  Live-Abnahmeprotokoll sichtbar dokumentiert bleiben.
- Er prueft, dass alle 18 v23-Anforderungen in der Matrix vorhanden sind.

Status: PASS im lokalen Abschlusslauf vom 13.07.2026; alle lokalen
Kundenanforderungen sind nachweisbar abgedeckt, nur echte externe
Live-Nachweise bleiben offen.

## Zahlungssperre bei nicht aktivem Abo

Anforderung: Wenn nicht mehr bezahlt wird, darf der Kunde nicht mehr normal mit
dem System arbeiten koennen. Datenschutzrechte duerfen dadurch aber nicht
abgeschnitten werden.

Aktueller Nachweis:

- `pending_payment`, `past_due` und `suspended` blockieren geschuetzte
  Kundenbereiche.
- Geschuetzte APIs liefern HTTP 402 mit `subscription_required`.
- Direkte E-Mail-Verarbeitung startet bei gesperrtem Account nicht.
- Lokale Daten werden durch die Sperre nicht geloescht.
- Datenschutzexport bleibt erreichbar.
- Billing-Portal bleibt erreichbar.
- Stripe-Webhook setzt `invoice.payment_failed` auf `past_due`.
- Stripe-Webhook setzt geloeschte Abos auf `suspended`.
- Negativpruefung blockiert ungueltige Preisplaene vor Account-Erstellung.
- `/payment-success` ohne gueltige Stripe-Session zeigt eine Verifizierungsfehlermeldung.
- `/stripe/webhook` lehnt eine falsche Signatur mit HTTP 400 ab.
- Neuer Final-Gate-Punkt `Local-only data and subscription lock safeguards`
  beweist diese Sperrlogik zusammen mit lokaler Datenverarbeitung in 14
  fokussierten Tests.

Status: PASS.

## DSGVO und lokale Verarbeitung

Anforderung: Daten sollen lokal auf dem Haupt-PC oder im privaten lokalen
Netzwerk gespeichert und verarbeitet werden. Betroffenenrechte muessen
technisch bedienbar bleiben.

Aktueller Nachweis:

- Datenschutzerklaerung beschreibt den Haupt-PC als lokales Mini-Rechenzentrum.
- Onboarding zeigt AVV/DSGVO-Zustimmung.
- Der Onboarding-Abschluss wird ohne AVV-Zustimmung serverseitig abgelehnt.
- Onboarding speichert bei AVV-Zustimmung Zeitstempel und AVV-Version.
- Booking-Widget erzwingt Datenschutz-Zustimmung.
- Hinweisversion und Zustimmungszeitpunkt werden gespeichert.
- Gast-Auskunft, Export, Berichtigung, Einschraenkung und Loeschung sind
  getestet.
- Retention-Cleanup anonymisiert alte Daten.
- Legal Hold verhindert automatische Loeschung bei gesperrten Faellen.
- Account-Export bleibt auch bei Zahlungssperre moeglich.
- Templates laden keine externen Skripte, Stylesheets, Fonts oder Bilder per
  `script`, `link` oder `img`.
- Superadmin-Diagramm nutzt einen lokalen Canvas-Chart statt CDN-Chart.js.
- `FORCE_OLLAMA=true` darf im lokalen Datenschutzmodus keine externe
  `OLLAMA_BASE_URL` aufrufen; die Verarbeitung faellt lokal zurueck.
- OpenAI- und Gemini-Aufrufe geben im lokalen Datenschutzmodus sofort einen
  lokalen Fehler zurueck und starten keinen Netzwerkaufruf.
- Google-Kalender-Service und OAuth-Flow bleiben im lokalen Datenschutzmodus
  deaktiviert.
- Neuer Final-Gate-Punkt `Local-only data and subscription lock safeguards`
  prueft lokale KI-/Kalender-Blockaden, Datenschutztexte, Widget-Zustimmung,
  E-Mail-Datenschutzhinweis und Abo-Sperre in einem sichtbaren 14er-Lauf.

Status: PASS fuer lokale technische Umsetzung.

Rechtlicher Restpunkt: Texte, AVV, TOMs und reale Betreiberangaben muessen vor
Live-Start anwaltlich bzw. organisatorisch freigegeben werden.

## E-Mail-System

Anforderung: Postfach abrufen, Reservierungs-E-Mails verarbeiten und Antwort an
den Gast senden. Absagen/zweite E-Mails muessen Buchungen aktualisieren.

Aktueller Nachweis:

- Lokaler E-Mail-Roundtrip ist PASS.
- Automatisiertes E-Mail-System ist PASS.
- Test prueft Antwortpfad, Buchungsfund, Seen-Flag und fehlgeschlagene
  Antwortzaehler.
- Kalender-/Buchungsstatus und Absage-Szenarien sind im Testbestand enthalten.

Status: PASS fuer lokalen Simulations- und App-Pfad.

Live-Restpunkt: Echter IMAP/SMTP-Test mit dediziertem Testpostfach ist PENDING.

## Stripe und Abrechnung

Anforderung: Nur bezahlte aktive Kunden duerfen arbeiten. Stripe-Zahlungen und
Webhooks muessen sicher verarbeitet werden.

Aktueller Nachweis:

- Checkout-/Webhook-/Billing-Schutztests sind PASS.
- Unbezahlte lokale Kunden bleiben `pending_payment`.
- Zahlungsfehler werden `past_due`.
- Gekuendigte/geloschte Abos werden `suspended`.
- Aktive/trialing Abos behalten Zugriff.
- MRR zaehlt nur aktive Plaene.

Status: PASS fuer lokale Schutzlogik.

Live-Restpunkt: Gehosteter Stripe-Checkout und echte Plan-Payments sind PENDING.

## Harte Live-Blocker

Diese Werte duerfen nicht mit Fake-Werten abgehakt werden. Der aktuelle
Produktionscheck vom 13.07.2026 meldet genau diese 14 fehlenden Produktionswerte:

1. `FLASK_SECRET_KEY` echt neu generieren.
2. `ENCRYPTION_KEY` echt neu generieren.
3. `DATABASE_URL` auf echte lokale PostgreSQL-Produktionsdatenbank setzen.
4. `BASE_URL` auf echte HTTPS-Domain setzen.
5. `STRIPE_PUBLISHABLE_KEY` aus dem Stripe-Live-Modus setzen.
6. `STRIPE_SECRET_KEY` aus dem Stripe-Live-Modus setzen.
7. `STRIPE_WEBHOOK_SECRET` aus dem echten Webhook setzen.
8. `STRIPE_PRICE_PLUS` auf echte Live-Price-ID setzen.
9. `STRIPE_PRICE_PRO` auf echte Live-Price-ID setzen.
10. `STRIPE_PRICE_ULTRA` auf echte Live-Price-ID setzen.
11. `LEGAL_ADDRESS` mit echter ladungsfaehiger Anschrift setzen.
12. `LEGAL_EMAIL` mit echter Datenschutz-/Kontaktadresse setzen.
13. `AUTH_SMTP_HOST` auf den echten lokalen/vertraglich freigegebenen SMTP-Server setzen.
14. `AUTH_SMTP_FROM` auf die echte Absenderadresse fuer Verifizierungs-, Reset- und Sicherheitsmails setzen.

Zusaetzlich bleiben zwei externe Tests offen:

1. Stripe-Checkout real abschliessen und verifizieren.
2. Echtes Testpostfach einrichten und IMAP/SMTP-Roundtrip verifizieren.

`RATELIMIT_STORAGE_URI` und `LEGAL_BUSINESS_NAME` bleiben vor Live-Start
fachlich zu pruefen; sie sind in der aktuellen Produktionspruefung aber nicht
mehr als FAIL gelistet.

## Freigabe-Regel

Live-Freigabe erst erteilen, wenn alle folgenden Befehle gruen sind:

```bash
python verify_final_customer_readiness.py --include-stripe-payments --send-email-roundtrip
python verify_production_readiness.py --env-file .env.production
python make_deploy_zip.py
```

Zusaetzlich muessen die manuellen Stripe- und E-Mail-Pruefer `PASS` melden:

```bash
python scratch\verify_manual_stripe_checkout.py
python scratch\verify_manual_email_roundtrip.py
```

## Entscheidung

Aktueller Stand: lokal kundenreif geprueft, Live-Freigabe noch nicht erteilt.

Begruendung: Es gibt keine Code-FAILs im lokalen Abschlusslauf, aber echte
externe Produktionswerte und reale externe Abnahmen fehlen noch.
