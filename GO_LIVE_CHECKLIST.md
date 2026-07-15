# Go-Live Sicherheits- und Deployment-Checkliste

Diese Checkliste beschreibt die sichere Inbetriebnahme auf dem vorgesehenen Hauptrechner oder im privaten lokalen Netzwerk.

Die kurze Hosting-Uebergabe steht zusaetzlich in `LIVE_HOSTING_SETUP.md` und gehoert zum Deployment-Paket.
Die finale Abnahme-Matrix steht in `FINAL_CUSTOMER_READINESS_AUDIT.md` und muss vor Live-Freigabe geprueft werden.
Das Live-Abnahmeprotokoll steht in `LIVE_ACCEPTANCE_PROTOCOL.md`; dort wird die echte Freigabe erst dokumentiert, wenn Stripe, IMAP/SMTP, Produktionswerte und rechtliche Pruefung abgeschlossen sind.
Die sichere externe Test-Uebergabe steht in `LIVE_EXTERNAL_TEST_PACKET.md`; dort sind die letzten echten Stripe-, IMAP/SMTP- und Produktionsnachweise ohne Secrets beschrieben.

## 1. Secrets und Umgebungsvariablen neu generieren

Da Test-Secrets waehrend der Entwicklung genutzt wurden, muessen fuer Produktion zwingend neue Werte erzeugt und nur als Server-Umgebungsvariablen eingetragen werden. Keine echten Secrets in `.env`, Git, ZIP-Dateien, Screenshots oder Berichte schreiben.

Neue App-Secrets erzeugen, ohne sie in Terminal-Logs auszugeben:

```bash
python generate_production_secrets.py --write
```

Der lokale Helfer legt `.env.production` bei Bedarf aus `.env.example` an,
setzt diese Werte direkt in der Datei und gibt die geheimen Werte nicht aus:

- `FLASK_SECRET_KEY`
- `ENCRYPTION_KEY`

Wenn nur das Deployment-ZIP oder ein Hosting-Dashboard verwendet wird, die
Werte im Secret-Manager des Hosters erzeugen/eintragen. Keine Secrets in
Terminal-Ausgaben, Chatnachrichten, Tickets oder Screenshots kopieren.

Wichtig:

- `MASTER_PASSWORD` muss in Produktion leer bzw. ungesetzt bleiben.
- `ALLOW_DEV_PAYMENT_BYPASS=false`
- `ALLOW_DEMO_CLIENT_FALLBACK=false`
- `EMAIL_DIAGNOSTIC_VERBOSE=false`

## 2. Stripe live konfigurieren

Stripe-Testwerte beweisen nur den Sandbox-Betrieb. Fuer echte Kunden muss Stripe im Live-Modus neu eingerichtet werden.

1. Im Stripe-Dashboard in den Live-Modus wechseln.
2. Drei Live-Produkte/Preise anlegen:
   - Plus: 29 EUR pro Monat
   - Pro: 79 EUR pro Monat
   - Ultra: 149 EUR pro Monat
3. Live-Preis-IDs als Server-Umgebungsvariablen setzen:
   - `STRIPE_PRICE_PLUS=price_...`
   - `STRIPE_PRICE_PRO=price_...`
   - `STRIPE_PRICE_ULTRA=price_...`
4. Live-API-Keys aus Stripe eintragen:
   - `STRIPE_PUBLISHABLE_KEY=<Stripe Publishable Key aus dem Live-Modus>`
   - `STRIPE_SECRET_KEY=<Stripe Secret Key aus dem Live-Modus>`
5. Stripe-Webhook im Live-Modus anlegen:
   - URL: `https://deine-domain.example/stripe/webhook`
   - Events:
     - `checkout.session.completed`
     - `invoice.payment_succeeded`
     - `invoice.payment_failed`
     - `customer.subscription.updated`
     - `customer.subscription.deleted`
   - Signing Secret als `STRIPE_WEBHOOK_SECRET=whsec_...` eintragen.
6. Stripe Customer Portal aktivieren:
   - Abo kuendigen erlauben
   - Planwechsel erlauben
   - Zahlungsmethode aktualisieren erlauben

## 3. Lokale Produktionsdatenbank und Rate-Limit-Storage

SQLite ist fuer den Mehrbenutzer-Produktionsbetrieb nicht geeignet und wird durch die Produktionspruefung blockiert.

- PostgreSQL einrichten und setzen:
  - `DATABASE_URL=postgresql://user:password@localhost:5432/smartbooking`
- Redis oder KeyDB fuer Rate Limits einrichten und setzen:
  - `RATELIMIT_STORAGE_URI=redis://localhost:6379/0`

## 4. Produktions-Sicherheitsflags

Diese Werte muessen fuer Produktion gesetzt oder leer bleiben:

- `FLASK_ENV=production`
- `LOCAL_ONLY_MODE=true`
- `FLASK_DEBUG=false`
- `DEBUG=false`
- `APP_DEBUG=false`
- `OAUTHLIB_INSECURE_TRANSPORT=0` oder gar nicht setzen
- `TRUST_PROXY_HEADERS=true`, wenn die App hinter Render/Heroku/Nginx laeuft
- `MASTER_PASSWORD=` leer oder ungesetzt
- `OPENAI_API_KEY=`, `GEMINI_API_KEY=`, `GOOGLE_CLIENT_ID=` und `GOOGLE_CLIENT_SECRET=` leer
- keine Datei `client_secret.json`

## 5. Rechtstexte und Stammdaten

Der Produktionsstart wird blockiert, wenn Pflichtdaten fehlen.

Setzen:

- `LEGAL_BUSINESS_NAME`
- `LEGAL_ADDRESS`
- `LEGAL_EMAIL`

Optional, aber empfohlen:

- `LEGAL_OWNER_NAME`
- `LEGAL_PHONE`
- `LEGAL_VAT_ID`
- `LEGAL_RESPONSIBLE_PERSON`

## 6. Deployment-Paket hochladen

Verwende fuer Deployment das lokale Paket:

```text
C:\Users\adrian\Desktop\email system\deploy_clean.zip
```

Das Paket wird mit folgendem Befehl neu gebaut:

```bash
python make_deploy_zip.py
```

Das Paket muss enthalten:

- `app.py`
- `requirements.txt`
- `Procfile`
- `runtime.txt`
- `LIVE_HOSTING_SETUP.md`
- `LIVE_ACCEPTANCE_PROTOCOL.md`
- `LIVE_EXTERNAL_TEST_PACKET.md`
- `DSGVO_BETRIEBSANLEITUNG.md`
- `FINAL_CUSTOMER_READINESS_AUDIT.md`
- `templates/`
- `static/`

Das Paket darf nicht enthalten:

- `.env`
- `instance/`
- `scratch/`
- `tests/`
- `test_app.py`
- `app.py.bak`
- lokale Datenbanken
- Cache- oder Logdateien

## 7. Verifikation vor Live-Schaltung

Lokal ausfuehren:

```bash
python verify_final_customer_readiness.py --include-stripe-payments --send-email-roundtrip
python scratch\browser_customer_test.py
python -m pytest test_app.py -q -k "trialing_client_can_use_public_booking_qr_and_widget or widget_email_validation_does_not_require_dns or calendar_booking_update_route_persists_details or manual_booking_reply_sends_via_client_mailbox or weather_rain_action_blocks_terrace_tables_locally or local_email_extracts_children_count or full_19_slot_prioritizes_20_and_next_day_19_alternatives or corner_table_request_selects_geometric_corner_table"
python -m pytest test_app.py -q -k "Widget or widget or QRCode or qr_code or PrivacyCompliance or SubscriptionAccessLock or manual_booking or booking_update or device or weather or children or local_email_extracts_children_count"
python -m pytest test_app.py -q -k "StripeBillingAndPayments or validate_stripe_payment_invalid_session_id or readiness_check_rejects_test_stripe_keys_by_default or readiness_check_can_allow_test_stripe_for_sandbox"
python scratch\verify_stripe_negative_tests.py
python -m pytest test_app.py -q -k "TestSecurityHardening or TestSecurityAndMultiTenancy or TestSuperAdminLogin or TestStaffMemberSystem or TestProductionSecurity or TestProductionSecurityGuards or no_sensitive_data_in_response or admin_route_blocked_for_regular_client or superadmin_routes_blocked_for_client or cross_origin_posts_blocked_for_sensitive_email_apis or staff_creation_rejects_invalid_email or staff_creation_rejects_disposable_email"
python -m pytest test_app.py -q -k "local_only_blocks_external_ollama_url_even_when_forced or local_only_blocks_cloud_ai_and_external_ollama_chat_calls or local_only_disables_google_calendar_service_and_oauth_flow or inactive_subscription_blocks_dashboard_and_keeps_local_data or inactive_subscription_blocks_protected_api_with_payment_required or inactive_subscription_blocks_direct_email_processing or inactive_subscription_keeps_privacy_exports_available or public_booking_inactive_or_incomplete_client_returns_404 or widget_requires_privacy_acknowledgement or widget_records_privacy_notice_version_and_time or widget_renders_new_privacy_checkbox_text or send_automated_email_reply_contains_new_privacy_note"
python -m pytest -q
python -m pytest tests -q
python verify_floorplan.py
python scratch\customer_readiness_audit.py
python scratch\verify_all_endpoints.py
python scratch\verify_qr_route.py
python scratch\verify_templates.py
python scratch\verify_ui_proof.py
python scratch\verify_ux_elements.py
python scratch\verify_email_system.py
python scratch\verify_local_email_roundtrip.py
python make_deploy_zip.py
```

Der zentrale Final-Gate-Lauf enthaelt zusaetzlich den Punkt
`Customer requirement coverage audit`. Dieser Punkt darf nur PASS melden, wenn
alle lokalen Kundenanforderungen sichtbar abgedeckt sind und nur echte externe
Live-Nachweise offen bleiben. Fuer die Kundensicht-Audits startet der
Final-Gate die lokale App selbst; einzelne Scratch-Pruefer brauchen dagegen
weiterhin eine bereits laufende lokale App.

Produktionskonfiguration pruefen:

```bash
python verify_production_readiness.py --env-file .env.production
```

Der Befehl ohne `--env-file` prueft die lokale `.env` und darf fuer den
echten Live-Start nicht als Produktionsnachweis verwendet werden.

Fuer den echten Live-Start darf kein Test-Stripe-Bypass verwendet werden.
Sandbox/Staging-Pruefungen mit Stripe-Testwerten muessen getrennt vom
Produktionsnachweis laufen.

## 8. Echte externe Abnahmetests

Diese Punkte koennen lokale Tests nicht ersetzen:

- Alle Stripe-Plan-Prices mit `scratch\verify_stripe_plan_payments.py` gegen die Sandbox pruefen.
- Stripe Checkout mit `scratch\start_manual_stripe_checkout.py` vorbereiten, im gehosteten Browser abschliessen und mit `scratch\verify_manual_stripe_checkout.py` pruefen.
- Lokalen App-E-Mail-Roundtrip mit `scratch\verify_local_email_roundtrip.py` pruefen; das beweist App-Sync, Buchung, Seen-Flag und SMTP-Antwortpfad ohne externe Passwoerter.
- Echtes IMAP/SMTP-Testpostfach mit `scratch\start_manual_email_roundtrip.py` anstossen und mit `scratch\verify_manual_email_roundtrip.py` pruefen.

Optionale Hilfsvariablen fuer diese manuellen Pruefer stehen in `.env.example`:

- `STRIPE_VERIFY_EMAIL`
- `EMAIL_ROUNDTRIP_GUEST_EMAIL`
- `EMAIL_ROUNDTRIP_GUEST_NAME`
- `EMAIL_ROUNDTRIP_GUEST_PASSWORD`
- `EMAIL_ROUNDTRIP_CLIENT`
- `EMAIL_ROUNDTRIP_SOURCE_PASSWORD`
- `EMAIL_ROUNDTRIP_SOURCE_SUBJECT`
- `EMAIL_ROUNDTRIP_SOURCE_BODY_HINT`
- `EMAIL_ROUNDTRIP_DATE`
- `EMAIL_ROUNDTRIP_TIME`
- `EMAIL_ROUNDTRIP_GUESTS`

Erst wenn beide Pruefer `VERIFICATION_RESULT=PASS` melden und die Produktionspruefung gruene Werte liefert, ist der Live-Start freigegeben.
Die Datei `LIVE_ACCEPTANCE_PROTOCOL.md` muss fuer jeden Pflichtnachweis ausgefuellt werden. Danach muss `FINAL_CUSTOMER_READINESS_AUDIT.md` ebenfalls auf `PASS` bzw. "Live-Freigabe erteilt" aktualisiert werden.

Der zentrale Abschlusspruefer `verify_final_customer_readiness.py` fasst diese Punkte zusammen. `FINAL_GATE_RESULT=PENDING` ist nur dann akzeptabel, wenn die Ausgabe ausschliesslich auf fehlende externe Test-Mailbox, offenen gehosteten Stripe-Checkout oder noch nicht gesetzte Produktionswerte zeigt. `FINAL_GATE_RESULT=FAIL` muss vor Live-Start behoben werden.
