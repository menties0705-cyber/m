# Live Hosting Setup

Diese Datei ist die kurze Uebergabe fuer den Live-Start. Sie enthaelt keine echten Secrets.

## Ziel

Die App ist lokal getestet. Fuer den echten Live-Start muessen jetzt nur noch die externen Produktionswerte im Hosting-Dashboard gesetzt und die letzten echten Browser-/Mailtests ausgefuehrt werden.

## 1. Hosting-Umgebung

Im Hosting-Dashboard als Environment Variables setzen:

```text
FLASK_ENV=production
FLASK_DEBUG=false
DEBUG=false
APP_DEBUG=false
ALLOW_DEV_PAYMENT_BYPASS=false
ALLOW_DEMO_CLIENT_FALLBACK=false
EMAIL_DIAGNOSTIC_VERBOSE=false
TRUST_PROXY_HEADERS=true
```

Nicht setzen oder leer lassen:

```text
MASTER_PASSWORD=
OAUTHLIB_INSECURE_TRANSPORT=
```

## 2. App-Secrets neu erzeugen

Diese Werte fuer Produktion neu generieren und nur im Hosting-Dashboard oder
in `.env.production` auf dem Hauptrechner eintragen. Im vollstaendigen
Projektordner kann der lokale Helfer genutzt werden, ohne Secrets auszugeben.
Wenn `.env.production` noch fehlt, legt er sie aus `.env.example` an:

```bash
python generate_production_secrets.py --write
```

Eintragen als:

```text
FLASK_SECRET_KEY=<neu-generierter-wert>
ENCRYPTION_KEY=<neu-generierter-wert>
```

Keine Entwicklungswerte, Terminal-Ausgaben, Screenshots, Tickets oder
Chatnachrichten als Produktions-Secrets verwenden.

## 3. Lokale Datenbank und Rate Limits

Die Anwendung laeuft im lokalen Datenschutzmodus auf dem Hauptrechner. Produktion nutzt PostgreSQL auf demselben Rechner oder im privaten lokalen Netzwerk:

```text
LOCAL_ONLY_MODE=true
DATABASE_URL=postgresql://user:password@localhost:5432/smartbooking
```

Rate Limits brauchen Redis oder KeyDB:

```text
RATELIMIT_STORAGE_URI=redis://localhost:6379/0
```

`memory://` ist fuer Produktion nicht erlaubt.

## 4. Stripe Live-Modus

Im Stripe-Dashboard in den Live-Modus wechseln und dort neue Live-Werte eintragen.

Required:

```text
STRIPE_PUBLISHABLE_KEY=pk_live_...
STRIPE_SECRET_KEY=sk_live_...
STRIPE_PRICE_PLUS=price_...
STRIPE_PRICE_PRO=price_...
STRIPE_PRICE_ULTRA=price_...
STRIPE_WEBHOOK_SECRET=whsec_...
```

Live-Produkte/Preise:

```text
Plus: 29 EUR / Monat
Pro: 79 EUR / Monat
Ultra: 149 EUR / Monat
```

Webhook-URL:

```text
https://DEINE-DOMAIN/stripe/webhook
```

Webhook-Events:

```text
checkout.session.completed
invoice.payment_succeeded
invoice.payment_failed
customer.subscription.updated
customer.subscription.deleted
```

Stripe Customer Portal aktivieren:

```text
Abo kuendigen
Plan wechseln
Zahlungsmethode aktualisieren
Rechnungen anzeigen
```

## 5. Rechtliche Pflichtwerte

Mindestens setzen:

```text
LEGAL_BUSINESS_NAME=
LEGAL_ADDRESS=
LEGAL_EMAIL=
```

Empfohlen:

```text
LEGAL_OWNER_NAME=
LEGAL_PHONE=
LEGAL_VAT_ID=
LEGAL_RESPONSIBLE_PERSON=
```

## 6. Externe Verarbeitung deaktiviert

Im lokalen Datenschutzmodus muessen Cloud-KI und Google Calendar deaktiviert bleiben:

```text
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
OPENAI_API_KEY=
GEMINI_API_KEY=
```

Eine Datei `client_secret.json` darf nicht bereitgestellt werden. Ollama darf nur ueber `localhost` oder eine private lokale Netzwerkadresse erreichbar sein. Stripe bleibt fuer Abonnementzahlungen und der selbst gewaehlte E-Mail-Anbieter fuer IMAP/SMTP die dokumentierte Ausnahme.

## 7. Verifikation vor Live-Start

Lokal vor Deployment:

```bash
python verify_final_customer_readiness.py --include-stripe-payments --send-email-roundtrip
python make_deploy_zip.py
```

Erwartet lokal aktuell:

```text
FINAL_GATE_RESULT=PENDING
```

Das ist nur akzeptabel, wenn die offenen Punkte genau diese sind:

```text
Hosted Stripe Checkout noch nicht im Browser bezahlt
Echtes Gast-Testpostfach noch nicht gesetzt
Production-Env-Werte noch nicht im Hosting gesetzt
```

Nach dem Setzen der Hosting-Werte:

```bash
python verify_production_readiness.py --env-file .env.production
```

Erwartet:

```text
Result: READY
```

Fuer den echten Live-Start darf kein Test-Stripe-Bypass verwendet werden.
Sandbox/Staging-Pruefungen mit Stripe-Testwerten muessen getrennt vom
Produktionsnachweis laufen.

## 8. Letzte echte externe Tests

Stripe:

```bash
python scratch\start_manual_stripe_checkout.py --plan plus
```

Dann die ausgegebene Checkout-URL im Browser mit einer Stripe-Testkarte bezahlen.

Danach:

```bash
python scratch\verify_manual_stripe_checkout.py
```

Nur akzeptieren, wenn:

```text
VERIFICATION_RESULT=PASS
CHECKOUT_COMPLETE_AND_PAID=True
LOCAL_CLIENT_ACTIVE=True
LOCAL_CLIENT_HAS_STRIPE_IDS=True
```

E-Mail:

In `.env` fuer den Test setzen:

```text
EMAIL_ROUNDTRIP_CLIENT=
EMAIL_ROUNDTRIP_GUEST_EMAIL=
EMAIL_ROUNDTRIP_GUEST_NAME=
EMAIL_ROUNDTRIP_GUEST_PASSWORD=
EMAIL_ROUNDTRIP_SOURCE_PASSWORD=
```

Dann:

```bash
python scratch\start_manual_email_roundtrip.py
```

Danach den ausgegebenen `VERIFY_COMMAND` ausfuehren.

Nur akzeptieren, wenn:

```text
VERIFICATION_RESULT=PASS
BOOKING_FOUND=True
SOURCE_EMAIL_SEEN=True
REPLY_EMAIL_FOUND=True
```

## 9. Deployment-Paket

Fuer Upload verwenden:

```text
deploy_clean.zip
```

Das Paket darf nicht enthalten:

```text
.env
instance/
scratch/
tests/
test_app.py
lokale Datenbanken
Logs
Cache-Dateien
```

Der letzte Paketcheck muss `SecretHitCount=0` melden.
