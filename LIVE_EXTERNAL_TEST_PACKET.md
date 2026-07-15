# Live External Test Packet

Diese Datei ist die sichere Uebergabe fuer die letzten externen Live-Nachweise.
Sie enthaelt keine echten Secrets. Echte Passwoerter, API-Keys und Webhook-
Secrets werden nur im Server/Hosting-Dashboard oder lokal in der nicht
mitgelieferten `.env.production` gesetzt.

Wichtig: Dieses Dokument liegt im sauberen `deploy_clean.zip`. Die genannten
`scratch\...`-Pruefer sind bewusst nicht im ZIP enthalten, weil sie nur fuer
Abnahme und Entwicklung gedacht sind. Diese Pruefer werden aus dem vollstaendigen
Projektordner auf dem Hauptrechner ausgefuehrt, nicht aus dem entpackten
Deployment-Paket.

## 1. Was vor dem finalen PASS noch fehlt

Der lokale Code- und Kundensichtstand ist geprueft. Fuer `FINAL_GATE_RESULT=PASS`
fehlen noch diese echten externen Nachweise:

1. Stripe-Plan-Zahlungen und gehosteter Checkout.
2. Echter IMAP/SMTP-E-Mail-Roundtrip.
3. Produktionskonfiguration mit echten Werten.
4. Rechtliche Freigabe der Texte und Betriebsprozesse.

## 2. Sichere Vorbereitung

Nie in Chat, Git, ZIP, Screenshots oder Berichte schreiben:

- `STRIPE_SECRET_KEY`
- `STRIPE_WEBHOOK_SECRET`
- `ENCRYPTION_KEY`
- `FLASK_SECRET_KEY`
- E-Mail-Passwoerter oder App-Passwoerter
- Datenbankpasswoerter

Erlaubt in Berichten sind nur maskierte Hinweise wie:

- `STRIPE_SECRET_KEY vorhanden`
- `Webhook empfaengt checkout.session.completed`
- `IMAP Login erfolgreich`
- `VERIFICATION_RESULT=PASS`

## 3. Produktionswerte, die gesetzt sein muessen

Im Server/Hosting-Dashboard setzen:

```text
FLASK_ENV=production
LOCAL_ONLY_MODE=true
FLASK_SECRET_KEY=<neu generierter Wert>
ENCRYPTION_KEY=<neu generierter Fernet-Wert>
DATABASE_URL=postgresql://...
RATELIMIT_STORAGE_URI=redis://...
BASE_URL=https://deine-domain.example
STRIPE_PUBLISHABLE_KEY=pk_live_...
STRIPE_SECRET_KEY=sk_live_...
STRIPE_WEBHOOK_SECRET=whsec_...
STRIPE_PRICE_PLUS=price_...
STRIPE_PRICE_PRO=price_...
STRIPE_PRICE_ULTRA=price_...
LEGAL_BUSINESS_NAME=<Betreibername>
LEGAL_ADDRESS=<ladungsfaehige Anschrift>
LEGAL_EMAIL=<Datenschutz-/Kontaktadresse>
```

Diese Werte leer oder ungesetzt lassen:

```text
MASTER_PASSWORD=
ALLOW_DEV_PAYMENT_BYPASS=
ALLOW_DEMO_CLIENT_FALLBACK=
EMAIL_DIAGNOSTIC_VERBOSE=
OPENAI_API_KEY=
GEMINI_API_KEY=
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
```

Pruefung:

```text
python verify_production_readiness.py --env-file .env.production
```

PASS-Kriterium:

```text
Result: READY
```

## 4. Stripe Live-/Sandbox-Abnahme

### 4.1 Plan-Zahlungen pruefen

Nur mit bewusst gesetzten Stripe-Test- oder Live-Werten ausfuehren:
Ausfuehrungsort: vollstaendiger Projektordner auf dem Hauptrechner.

```text
python scratch\verify_stripe_plan_payments.py
```

PASS-Kriterien:

```text
PLAN_PLUS_PAYMENT_ARRIVED=True
PLAN_PRO_PAYMENT_ARRIVED=True
PLAN_ULTRA_PAYMENT_ARRIVED=True
ALL_PLAN_PAYMENTS_ARRIVED=True
VERIFICATION_RESULT=PASS
```

### 4.2 Gehosteten Checkout pruefen

Checkout vorbereiten:
Ausfuehrungsort: vollstaendiger Projektordner auf dem Hauptrechner.

```text
python scratch\start_manual_stripe_checkout.py --plan plus
```

Dann:

1. `CHECKOUT_URL` im Browser oeffnen.
2. Zahlung mit erlaubten Test- oder Live-Testdaten abschliessen.
3. Rueckleitung zur App pruefen.
4. `CHECKOUT_EMAIL` fuer die Nachpruefung verwenden.

Nachpruefung:

```text
python scratch\verify_manual_stripe_checkout.py <CHECKOUT_EMAIL>
```

PASS-Kriterien:

```text
CHECKOUT_COMPLETE_AND_PAID=True
LOCAL_CLIENT_ACTIVE=True
LOCAL_CLIENT_HAS_STRIPE_IDS=True
VERIFICATION_RESULT=PASS
```

## 5. Echter IMAP/SMTP-Roundtrip

Vorbereitung:

1. Dediziertes Gast-Testpostfach anlegen.
2. Dediziertes Restaurant-/App-Postfach anlegen.
3. IMAP und SMTP beim Anbieter aktivieren.
4. App-Passwoerter nutzen, falls der Anbieter das verlangt.
5. Diese Postfaecher nicht fuer echte Gaeste verwenden.

Starter:
Ausfuehrungsort: vollstaendiger Projektordner auf dem Hauptrechner.

```text
set EMAIL_ROUNDTRIP_CLIENT=<kunde-oder-slug>
set EMAIL_ROUNDTRIP_GUEST_EMAIL=<gast-testadresse>
set EMAIL_ROUNDTRIP_GUEST_NAME=Max Mustermann
set EMAIL_ROUNDTRIP_GUEST_PASSWORD=<app-passwort-des-gastpostfachs>
set EMAIL_ROUNDTRIP_DATE=<yyyy-mm-dd>
set EMAIL_ROUNDTRIP_TIME=19:00
set EMAIL_ROUNDTRIP_GUESTS=2
python scratch\start_manual_email_roundtrip.py
```

Nachpruefung:

```text
python scratch\verify_manual_email_roundtrip.py --client <kunde-oder-slug> --guest-email <gast-testadresse> --guest-name "Max Mustermann"
```

PASS-Kriterien:

```text
BOOKING_FOUND=True
SOURCE_EMAIL_CHECK_ATTEMPTED=True
SOURCE_EMAIL_FOUND=True
SOURCE_EMAIL_SEEN=True
REPLY_EMAIL_CHECK_ATTEMPTED=True
REPLY_EMAIL_FOUND=True
VERIFICATION_RESULT=PASS
```

Zusaetzlich manuell pruefen:

- Buchung ist im Kalender sichtbar.
- Gastname, Datum, Uhrzeit und Personenzahl stimmen.
- Antwortmail ist beim Gast angekommen.
- Absage-Mail streicht den Termin im Kalender.
- Folge-Mail wird als Thread erkannt.
- Tischwunsch "in der Ecke" waehlt einen Ecktisch.
- Wenn 19:00 voll ist, werden 20:00 und der naechste passende Tag um 19:00 vorgeschlagen.

## 6. Finaler Gate-Lauf

Wenn Stripe, E-Mail und Produktionswerte vorbereitet sind:

```text
python verify_final_customer_readiness.py --include-stripe-payments --send-email-roundtrip
```

PASS-Kriterium:

```text
FINAL_GATE_RESULT=PASS
```

Falls weiterhin `PENDING` erscheint, nur dann akzeptieren, wenn im Protokoll
bewusst steht, welcher externe Nachweis noch fehlt. Fuer echte Freigabe muss
`LIVE_ACCEPTANCE_PROTOCOL.md` ausgefuellt werden.

## 7. Freigabe-Regel

Live-Freigabe darf erst erfolgen, wenn alle Punkte erfuellt sind:

- `verify_production_readiness.py --env-file .env.production` meldet `Result: READY`.
- Stripe-Plan-Zahlungen melden `VERIFICATION_RESULT=PASS`.
- Gehosteter Stripe-Checkout meldet `VERIFICATION_RESULT=PASS`.
- Echter IMAP/SMTP-Roundtrip meldet `VERIFICATION_RESULT=PASS`.
- `verify_final_customer_readiness.py --include-stripe-payments --send-email-roundtrip` meldet `FINAL_GATE_RESULT=PASS`.
- Rechtliche Freigabe ist dokumentiert.
- `deploy_clean.zip` enthaelt keine `.env`, keine Datenbank, keine Tests, kein `scratch` und keine Secrets.
