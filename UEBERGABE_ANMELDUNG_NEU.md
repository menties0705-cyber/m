# Übergabe-Prompt: Anmeldung & Registrierung neu bauen (SmartBooking)

> Kopiere den Abschnitt **„PROMPT ZUM KOPIEREN"** unten komplett in die andere KI.
> Der Rest ist Hintergrund für dich.

---

## Was kaputt ist (von mir verifiziert)
Beide Symptome haben **dieselbe Ursache**: In `.env` sind `AUTH_SMTP_HOST/FROM/USER/PORT` **leer**.
- `send_auth_email()` (app.py ~Zeile 4815) sendet dann nichts → **keine 2FA-, Verifikations- oder Reset-Mail**.
- Registrierung setzt Konto auf `pending_verification`; Login blockt diesen Status → **man kommt nie rein, landet immer wieder auf Login**.
- `FLASK_ENV=development` ist gesetzt → Cookies sind NICHT das Problem (`SESSION_COOKIE_SECURE=False`).

## Wichtig vor der Übergabe
Es liegt **viel uncommittete Arbeit** im Working Tree (Codex-Stand). **Zuerst committen**, damit nichts verloren geht:
`git add -A && git commit -m "Snapshot vor Anmeldungs-Neubau"` (Datei `"Als Administrator ausfuehren"` vorher ignorieren/löschen).

---

## PROMPT ZUM KOPIEREN

Du arbeitest an „SmartBooking", einem deutschen Flask + SQLAlchemy + SQLite SaaS‑Reservierungssystem (reines Restaurant‑Produkt). Start: `python app.py`, läuft lokal auf http://127.0.0.1:5001 mit `use_reloader=False` (app.py‑Änderungen brauchen Neustart, Templates laden automatisch neu). Hauptdatei `app.py` (~11.000+ Zeilen). Auth‑Templates in `templates/` (`_auth_layout.html`, `login.html`, `trial_signup.html`, `email_verification.html`, `forgot_password.html`, `reset_password.html`, `two_factor.html`, `account_two_factor.html`, `checkout.html`, `payment_success.html`, `payment_cancel.html`, `pending_payment.html`), Frontend in `static/account-flow.css` und `static/account-flow.js`.

AUFGABE: Baue **Anmeldung + Registrierung + alles Zugehörige** (E‑Mail‑Verifikation, Passwort‑Reset, 2FA) sauber neu bzw. repariere sie grundlegend. Aktuell kommt keine 2FA‑/Verifikations‑Mail an und man landet nach der Anmeldung immer wieder auf der Login‑Seite.

BESTÄTIGTE URSACHE (zuerst beheben): In der lokalen `.env` sind `AUTH_SMTP_HOST/FROM/USER/PORT` leer. Dadurch verschickt `send_auth_email()` nichts, die Registrierung bleibt in `pending_verification` hängen und der Login blockt diesen Status → Dauerschleife.

KERNANFORDERUNGEN:
1. **Muss lokal OHNE echten SMTP funktionieren.** Wenn `FLASK_ENV=development` ODER `AUTH_SMTP_HOST` leer ist: den Verifikations‑/2FA‑/Reset‑Code NICHT per Mail verlangen, sondern **direkt am Bildschirm anzeigen und zusätzlich ins Log schreiben** (z. B. „Dein Bestätigungscode: 123456"), sodass der komplette Flow lokal ohne Mailserver durchläuft. Wenn `AUTH_SMTP_*` gesetzt ist: echte Mail senden. Registrierung darf NIEMALS mit HTTP 503 abbrechen oder das Konto löschen, nur weil kein SMTP konfiguriert ist.
2. **Login‑Loop beheben:** Nach erfolgreicher Anmeldung (inkl. 2FA) landet man im Dashboard und bleibt eingeloggt (Session bleibt bestehen).
3. **Klarer, durchgängiger Flow:** Registrierung (Wahl: 14‑Tage‑Trial ODER direktes Abo) → E‑Mail‑Verifikation (lokal per angezeigtem Code) → Login → ggf. 2FA → Dashboard. Passwort‑vergessen → Reset. Keine Sackgassen: die Warteseite braucht „Code erneut anzeigen/senden".

NICHT KAPUTT MACHEN / BEIBEHALTEN (wurde bewusst sicher gemacht):
- **Kein Account‑Takeover:** `/process-checkout` und `start_trial` dürfen bei einem **bestehenden** Konto NIEMALS Passwort oder `login_email` überschreiben (immer auf Login umleiten). Passwort nur bei echter Neuanlage bzw. über den signierten Reset‑Token setzen.
- **Login ausschließlich über die eindeutige `login_email`** (nicht über `imap_email`/`inbound_email`).
- Super‑Admin‑2FA‑Ersteinrichtung braucht E‑Mail‑Code **und** TOTP (lokal Code anzeigen).
- Wahl „14 Tage Trial vs. direktes Abo" beibehalten, manipulationssicher bis zur Bestätigung.
- **Stripe im Sandbox-/Testmodus** lassen (`sk_test_`, Testpreise Plus/Pro/Ultra) — keine Live‑Zahlungen auslösen.
- Einheitliches Design über `account-flow.css` + `_auth_layout.html` beibehalten (alle Konto‑/Zahlungsseiten gleich aussehend).
- Reines Restaurant‑Produkt (keine Hotel/Arzt/Spa/Branchen‑Optionen).
- Timing‑Angleichung im Login (Dummy‑Hash) und generische Fehlermeldungen (keine User‑Enumeration) beibehalten.

RELEVANTE STELLEN in app.py: Routen/Funktionen `login`, `start_trial`, `verify_email`, `forgot_password`, `reset_password`, `two_factor_setup`, `two_factor`, Konto‑2FA (`/konto/2fa`), `process_checkout`; Helfer `send_auth_email`, `_send_email_verification`, `_find_principal_by_email`, `normalize_login_email`, `_finish_principal_login`, `_begin_two_factor_login`, `_valid_auth_token`, `_matching_one_time_code`.

ARBEITSWEISE/ABNAHME:
- Bestehende Tests dürfen nicht brechen: `pytest test_app.py -q` (~400 Tests); neue Tests für den neuen Flow ergänzen.
- Nach app.py‑Änderungen Server neu starten (`python app.py`, Port 5001).
- Am Ende den kompletten Flow im Browser durchklicken: Registrierung → Code am Bildschirm → Login → 2FA → Dashboard; separat Passwort‑Reset. Screenshots/Belege liefern.
- Sinnvoll committen.

Bitte zuerst kurz den Ist‑Zustand der genannten Routen ansehen und dann umsetzen. Frag nach, wenn eine Design‑Entscheidung nötig ist (z. B. ob E‑Mail‑Verifikation lokal ganz optional sein soll).

---

## Anhang: weitere offene Funde aus einem 4‑Agenten‑Review (optional mitfixen)

**Sicherheit (niedrig):**
- `complete_setup`: Admin‑Passwort ohne Mindestlänge (8) / ohne Re‑Auth.
- Gast‑E‑Mail ungefiltert im `Content-Disposition`‑Dateinamen (Datenauskunft‑Export).
- CSP erlaubt Inline‑`on*`‑Handler (`script-src-attr 'unsafe-inline'`).
- Kein Server‑Längenlimit für `impressum_text`/`email_footer_note`.
- Wegwerf‑E‑Mail‑Blocklist zu klein (nur ~11 Domains).

**Code‑Qualität (hoch):**
- **Postgres‑Migration divergiert**: `num_children` + Privacy‑Spalten fehlen im Postgres‑Pfad → `UndefinedColumn` bei bestehendem Postgres (lokal SQLite egal, vor PG‑Deploy fixen).
- Tisch‑Empfehlung führt dieselben 3 DB‑Queries doppelt aus (rooms/elements/tables) → als Parameter durchreichen.
- Migrationsfunktion verschluckt alle Exceptions → halb‑migriertes Schema möglich; bei Fehler `rollback()` + `raise`.
- `GET /api/device/list` schreibt/committet in die DB (sollte lesend sein).
- Tautologische `VALID_*_COLUMNS`‑Prüfungen (toter Code).
- `widget_book`: ungültiger `children`‑Wert wird still auf 0 gesetzt (inkonsistent zu `high_chairs`).

**UX (hoch):**
- Buchungs‑Widget: Feld‑Labels ohne `for` (Screenreader/Tap kaputt).
- E‑Mail‑Verifikationsseite ist Sackgasse (kein „erneut senden", Dauer‑Spinner suggeriert Aktivität).
- Kinderstuhl‑Feld `max="0"` → kryptische Browser‑Fehlermeldung; Feld sichtbar sperren + Hinweis.
- `onboarding.html`: kein Mobil‑Layout (keine Media‑Query).
- Sprachmix im Widget‑Absenden‑Button nach Fehler.

**Docs (hoch):**
- `AUTH_SMTP_*` fehlt in den Go‑Live‑Checklisten (ohne SMTP keine Registrierung möglich) — sollte dokumentiert werden.
- Widersprüchliche Testzahlen in `FINAL_CUSTOMER_READINESS_AUDIT.md` (400 vs. 391).
- `LIVE_ACCEPTANCE_PROTOCOL.md` veraltet; DSGVO‑Anleitung deckt Allergie‑(Art. 9)‑Daten/Löschung nicht ab.

## Sicherheit, die BEREITS gut ist (nicht anfassen)
Mandanten‑Isolation (`client_id`), CSRF‑Tokens, Session‑Rotation, echte AES‑256‑GCM‑Verschlüsselung (Allergien/IMAP), starke Reset‑Tokens (256 Bit, gehasht, einmalig, TTL), Stripe‑Webhook signaturgeprüft.
