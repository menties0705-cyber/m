# Live-Abnahmeprotokoll

Dieses Protokoll wird erst nach den echten externen Tests ausgefuellt.
Es enthaelt keine Secrets und darf keine Passwoerter, API-Keys oder Webhook-Secrets enthalten.

Aktueller Status: lokale Kundenreife bestanden am 04.07.2026, Live-Freigabe noch nicht erteilt.

Letzter lokaler Final-Gate-Stand:

- Datum: 04.07.2026 20:46 Uhr
- Ergebnis: `FINAL_GATE_RESULT=PENDING`, ausschliesslich wegen externer Live-Nachweise
- Lokal: 20 PASS, 0 FAIL, 3 PENDING, 2 SKIPPED
- Haupttests: `365 passed, 1 warning`
- Browser-Kundensicht: 58 bestanden, 0 Fehler, 0 Warnungen; Final-Gate startet die lokale App fuer diesen Pruefschritt selbst
- v23 Feature-Matrix: `30 passed`, `V23_FEATURE_MATRIX_RESULT=PASS`
- Kundenanforderungs-Abdeckung: `CUSTOMER_REQUIREMENT_COVERAGE_RESULT=PASS`

## 1. Pflichtnachweise vor Live-Freigabe

| Bereich | Befehl / Nachweis | Erwartetes Ergebnis | Ist-Ergebnis | Freigabe |
| --- | --- | --- | --- | --- |
| Voller Final-Gate | `python verify_final_customer_readiness.py --include-stripe-payments --send-email-roundtrip` | `FINAL_GATE_RESULT=PASS` | offen | nein |
| Lokaler Final-Gate ohne externe Live-Ausloesung | `python verify_final_customer_readiness.py` | keine Code-FAILs, nur echte Live-Nachweise PENDING/SKIPPED | `FINAL_GATE_RESULT=PENDING`, 20 PASS, 0 FAIL am 04.07.2026 20:46 Uhr | lokal ja |
| Produktion | `python verify_production_readiness.py --env-file .env.production` | `Result: READY` | offen | nein |
| Stripe Plan-Zahlungen | `python scratch\verify_stripe_plan_payments.py` | `VERIFICATION_RESULT=PASS` | offen | nein |
| Hosted Stripe Checkout | `python scratch\start_manual_stripe_checkout.py`, Checkout im Browser bezahlen, danach `python scratch\verify_manual_stripe_checkout.py` | `VERIFICATION_RESULT=PASS` | offen | nein |
| Echtes IMAP/SMTP-Testpostfach | `python scratch\start_manual_email_roundtrip.py`, danach `python scratch\verify_manual_email_roundtrip.py` | `VERIFICATION_RESULT=PASS` | offen | nein |
| Kundensicht-E2E | `python scratch\browser_customer_test.py` | 0 Fehler, 0 Warnungen | lokal PASS am 04.07.2026: 58 bestanden, 0 Fehler, 0 Warnungen; im Final-Gate mit eigenem App-Start | lokal ja |
| v23 Feature-Matrix | `python scratch\verify_v23_feature_matrix.py` | `V23_FEATURE_MATRIX_RESULT=PASS` | lokal PASS am 04.07.2026: 30 passed, inklusive 14-Tage-Trial-Logik | lokal ja |
| Kundenanforderungs-Abdeckung | interner Final-Gate-Punkt `Customer requirement coverage audit` | `CUSTOMER_REQUIREMENT_COVERAGE_RESULT=PASS` | lokal PASS am 04.07.2026 | lokal ja |
| Deployment ZIP | `python make_deploy_zip.py` und ZIP-Runtime-Probe im Final-Gate | `PASS clean`, `extracted app compiles` | lokal PASS am 05.07.2026: 43 Dateien, Secret-Helfer enthalten, keine `.env`, keine Tests, kein `scratch` | lokal ja |
| Secret-Helfer im ZIP | `python scratch\verify_secret_helper_zip.py` | `SECRET_HELPER_ZIP_RESULT=PASS` | lokal PASS am 05.07.2026: `.env.production` wird aus `.env.example` erstellt, Secrets werden nicht ausgegeben | lokal ja |

## 2. Stripe-Abnahme

Vorbereitung:

1. Stripe Live- oder Sandbox-Modus bewusst auswaehlen.
2. Plus, Pro und Ultra Preise im selben Stripe-Konto anlegen.
3. `STRIPE_PRICE_PLUS`, `STRIPE_PRICE_PRO`, `STRIPE_PRICE_ULTRA` setzen.
4. Webhook-Endpoint `/stripe/webhook` anlegen.
5. Webhook-Events aktivieren:
   - `checkout.session.completed`
   - `invoice.payment_succeeded`
   - `invoice.payment_failed`
   - `customer.subscription.updated`
   - `customer.subscription.deleted`

Abnahme:

| Test | Ergebnis |
| --- | --- |
| Plus Checkout bezahlt und Client aktiv | offen |
| Pro Checkout bezahlt und Client aktiv | offen |
| Ultra Checkout bezahlt und Client aktiv | offen |
| Webhook-Signatur prueft korrekt | offen |
| Falsche Webhook-Signatur bleibt blockiert | lokal PASS |
| Payment Success ohne gueltige Session bleibt blockiert | lokal PASS |
| Billing-Portal erreichbar fuer zahlenden Kunden | offen |
| Zahlungsverzug sperrt Arbeitszugriff, Datenschutzexport bleibt erreichbar | lokal PASS |

## 3. E-Mail-Abnahme

Vorbereitung:

1. Dediziertes Test-Gastpostfach anlegen.
2. Dediziertes App-/Restaurant-Postfach einrichten.
3. IMAP und SMTP beim Anbieter aktivieren.
4. App-Passwort verwenden, falls der Anbieter das verlangt.
5. Keine echten Passwoerter in Berichte, Screenshots oder Git schreiben.

Abnahme:

| Test | Ergebnis |
| --- | --- |
| Testmail landet im Restaurant-Postfach | offen |
| App liest die Mail per IMAP | offen |
| Buchung wird lokal gespeichert | offen |
| Original-Mail wird als gesehen markiert | offen |
| Antwortmail wird per SMTP an Gast gesendet | offen |
| Antwort kommt im Gastpostfach an | offen |
| Absage-Mail storniert Buchung im Kalender | lokal PASS fuer Logik, echter Mailtest offen |
| Thread-Kontext fuer Folge-Mail wird erkannt | lokal PASS |
| Tischwunsch "in der Ecke" waehlt Ecktisch | lokal PASS |
| 19:00 voll schlaegt 20:00 und naechsten Tag 19:00 vor | lokal PASS |

## 4. Produktionskonfiguration

Diese Werte muessen im Server/Hosting-Dashboard gesetzt sein, nicht im ZIP:

- `FLASK_ENV=production`
- `FLASK_SECRET_KEY`
- `ENCRYPTION_KEY`
- `DATABASE_URL`
- `RATELIMIT_STORAGE_URI`
- `BASE_URL`
- `STRIPE_PUBLISHABLE_KEY`
- `STRIPE_SECRET_KEY`
- `STRIPE_WEBHOOK_SECRET`
- `STRIPE_PRICE_PLUS`
- `STRIPE_PRICE_PRO`
- `STRIPE_PRICE_ULTRA`
- `LEGAL_BUSINESS_NAME`
- `LEGAL_ADDRESS`
- `LEGAL_EMAIL`

Der aktuelle Produktionscheck scheitert konkret noch an diesen 12 Werten:

- `FLASK_SECRET_KEY`
- `ENCRYPTION_KEY`
- `DATABASE_URL`
- `BASE_URL`
- `STRIPE_PUBLISHABLE_KEY`
- `STRIPE_SECRET_KEY`
- `STRIPE_WEBHOOK_SECRET`
- `STRIPE_PRICE_PLUS`
- `STRIPE_PRICE_PRO`
- `STRIPE_PRICE_ULTRA`
- `LEGAL_ADDRESS`
- `LEGAL_EMAIL`

Diese Werte muessen leer oder ungesetzt bleiben:

- `MASTER_PASSWORD`
- `ALLOW_DEV_PAYMENT_BYPASS`
- `ALLOW_DEMO_CLIENT_FALLBACK`
- `EMAIL_DIAGNOSTIC_VERBOSE`
- `OPENAI_API_KEY`
- `GEMINI_API_KEY`
- `GOOGLE_CLIENT_ID`
- `GOOGLE_CLIENT_SECRET`

## 5. Rechtliche Freigabe

Vor echtem Kundenbetrieb pruefen lassen:

| Dokument / Thema | Status |
| --- | --- |
| Datenschutzerklaerung | anwaltlich offen |
| AVV / Auftragsverarbeitung | anwaltlich offen |
| TOMs / technische und organisatorische Massnahmen | organisatorisch offen |
| Impressum und Betreiberangaben | organisatorisch offen |
| Stripe als externer Zahlungsdienstleister dokumentiert | organisatorisch offen |
| E-Mail-Anbieter als externer Dienst dokumentiert | organisatorisch offen |

## 6. Freigabeentscheidung

Live-Freigabe darf erst gesetzt werden, wenn:

1. alle Pflichtnachweise in Abschnitt 1 auf PASS stehen,
2. `verify_production_readiness.py --env-file .env.production` `Result: READY` meldet,
3. Stripe und echtes IMAP/SMTP jeweils real verifiziert sind,
4. keine echten Secrets im ZIP oder in Berichten stehen,
5. die rechtliche Freigabe dokumentiert ist.

Freigabe:

| Feld | Wert |
| --- | --- |
| Freigabe erteilt | nein |
| Datum | offen |
| Verantwortliche Person | offen |
| Bemerkung | Live-Freigabe noch blockiert durch externe Nachweise |
