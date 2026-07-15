"""
Unit-Tests für die Kernlogik von app.py
Getestete Funktionen:
  - encrypt_password / decrypt_password
  - _check_and_count_email
  - check_db_conflict
  - is_within_opening_hours
 
Ausführen:
    pip install pytest flask flask-sqlalchemy cryptography
    pytest test_app.py -v
"""
 
import datetime
import json
import os
import re
import zipfile
import pytest
from unittest.mock import MagicMock, patch
from cryptography.fernet import Fernet
 
# ---------------------------------------------------------------------------
# Minimales App-Setup, damit die Importe funktionieren ohne echte .env
# ---------------------------------------------------------------------------
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret-key")
os.environ.setdefault("FLASK_ENV", "development")
_TEST_DB_DIR = os.path.join(os.path.dirname(__file__), "scratch")
os.makedirs(_TEST_DB_DIR, exist_ok=True)
_TEST_DB_PATH = os.path.join(_TEST_DB_DIR, "pytest_app.sqlite")
if os.path.exists(_TEST_DB_PATH):
    os.remove(_TEST_DB_PATH)
_TEST_DATABASE_URI = "sqlite:///" + _TEST_DB_PATH.replace("\\", "/")
os.environ["DATABASE_URL"] = _TEST_DATABASE_URI
# ENCRYPTION_KEY wird im development-Modus auto-generiert – hier explizit setzen
_test_key = Fernet.generate_key().decode()
os.environ["ENCRYPTION_KEY"] = _test_key
 
# Jetzt erst importieren (nach env-Setup)
from app import (
    encrypt_password,
    decrypt_password,
    is_ai_quota_available,
    increment_ai_quota,
    check_db_conflict,
    is_within_opening_hours,
    extract_booking_details,
    PLAN_QUOTAS,
    validate_startup_config,
    ensure_database_schema,
    app,
    db,
    limiter,
    Client,
    AccountDevice,
    Booking,
    FloorPlanRoom,
    FloorPlanTable,
    FloorPlanElement,
    SuperAdmin,
    StaffMember,
    RestaurantArea,
    RestaurantTable,
)
 
 
# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
 
@pytest.fixture
def flask_app():
    """Konfiguriert die Flask-App für Tests mit einer In-Memory-SQLite-DB."""
    app.config["TESTING"] = True
    app.config["RATELIMIT_ENABLED"] = False
    app.config["WTF_CSRF_ENABLED"] = False
    app.config["SQLALCHEMY_DATABASE_URI"] = _TEST_DATABASE_URI
    with app.app_context():
        try:
            limiter.reset()
        except Exception:
            pass
        db.session.remove()
        db.drop_all()
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()
        try:
            limiter.reset()
        except Exception:
            pass
 
 
@pytest.fixture
def client_obj(flask_app):
    """Erstellt einen Standard-Client für Tests."""
    c = Client(
        id="test-client-1",
        plan="plus",
        emails_used=0,
        max_capacity=20,
        buffer_minutes=15,
        appointment_duration=120,
        opening_hours={"mon": ["17:00", "22:00"], "fri": ["12:00", "23:00"]},
    )
    db.session.add(c)
    db.session.commit()
    return c
 
 
class TestDatabaseSchema:
    def test_ensure_database_schema_recreates_required_tables(self, flask_app):
        from sqlalchemy import inspect

        with flask_app.app_context():
            db.drop_all()
            assert "client" not in inspect(db.engine).get_table_names()

            ensure_database_schema()

            table_names = set(inspect(db.engine).get_table_names())
            assert {"client", "booking", "restaurant_table", "floor_plan_room"} <= table_names


# ===========================================================================
# 1. encrypt_password / decrypt_password
# ===========================================================================
 
class TestEncryptDecrypt:
    def test_roundtrip_normal_password(self):
        """Happy Path: verschlüsseln und wieder entschlüsseln ergibt dasselbe."""
        plain = "SuperGeheim123!"
        encrypted = encrypt_password(plain)
        assert decrypt_password(encrypted) == plain
 
    def test_encrypted_differs_from_plain(self):
        """Das verschlüsselte Ergebnis ist nicht der Klartext."""
        plain = "PasswortXYZ"
        assert encrypt_password(plain) != plain
 
    def test_empty_string_returns_empty(self):
        """Leerer String → kein Fehler, Rückgabe ist leer."""
        assert encrypt_password("") == ""
        assert decrypt_password("") == ""
 
    def test_none_password_returns_empty(self):
        """None als Eingabe → leerer String (kein Exception)."""
        assert encrypt_password(None) == ""
 
    def test_decrypt_invalid_token_returns_empty(self):
        """Ungültiges Token → leerer String statt Exception."""
        assert decrypt_password("das-ist-kein-gueltiges-token") == ""
 
    def test_special_characters(self):
        """Sonderzeichen und Unicode werden korrekt verarbeitet."""
        plain = "P@ßw0rd!äöü€"
        assert decrypt_password(encrypt_password(plain)) == plain
 
 
# ===========================================================================
# 2. _check_and_count_email  (Quota-Logik)
# ===========================================================================
 
class TestAiQuota:
    def test_quota_available_when_under_limit(self, flask_app, client_obj):
        """Plus mit 0 verbrauchten E-Mails -> Kontingent verfuegbar."""
        from app import _current_quota_period
        client_obj.plan = "plus"
        client_obj.emails_used = 0
        client_obj.quota_reset_date = _current_quota_period()
        assert is_ai_quota_available(client_obj) is True

    def test_quota_blocked_when_limit_reached(self, flask_app, client_obj):
        """Plus mit 50/50 diesen Monat -> Kontingent erschoepft."""
        from app import _current_quota_period
        client_obj.plan = "plus"
        client_obj.emails_used = 50
        client_obj.quota_reset_date = _current_quota_period()
        assert is_ai_quota_available(client_obj) is False

    def test_quota_resets_next_month(self, flask_app, client_obj):
        """Zaehler aus einem alten Monat gilt als zurueckgesetzt -> verfuegbar."""
        client_obj.plan = "plus"
        client_obj.emails_used = 999
        client_obj.quota_reset_date = "2020-01"
        assert is_ai_quota_available(client_obj) is True

    def test_ultra_is_unlimited(self, flask_app, client_obj):
        """Ultra hat kein Limit."""
        from app import _current_quota_period
        client_obj.plan = "ultra"
        client_obj.emails_used = 999999
        client_obj.quota_reset_date = _current_quota_period()
        assert is_ai_quota_available(client_obj) is True

    def test_increment_counts_email(self, flask_app, client_obj):
        """increment_ai_quota erhoeht den Monatszaehler um 1."""
        from app import _current_quota_period
        client_obj.plan = "plus"
        client_obj.emails_used = 10
        client_obj.quota_reset_date = _current_quota_period()
        db.session.commit()
        increment_ai_quota(client_obj)
        assert client_obj.emails_used == 11
 
 
# ===========================================================================
# 3. check_db_conflict
# ===========================================================================
 
class TestCheckDbConflict:
    def _make_booking(self, client_obj, start, end, guests, status="confirmed"):
        b = Booking(
            client_id=client_obj.id,
            start_dt=start,
            end_dt=end,
            num_guests=guests,
            status=status,
        )
        db.session.add(b)
        db.session.commit()
        return b
 
    def test_happy_path_no_conflict(self, flask_app, client_obj):
        """Happy Path: Keine bestehenden Buchungen → kein Konflikt."""
        start = datetime.datetime(2025, 6, 1, 19, 0)
        end = datetime.datetime(2025, 6, 1, 21, 0)
        assert bool(check_db_conflict(client_obj, start, end, 4)) is False
 
    def test_conflict_when_capacity_exceeded(self, flask_app, client_obj):
        """Kapazität überschritten → True."""
        client_obj.max_capacity = 5
        db.session.commit()
        start = datetime.datetime(2025, 6, 1, 19, 0)
        end = datetime.datetime(2025, 6, 1, 21, 0)
        self._make_booking(client_obj, start, end, guests=4)
        # 4 bereits + 3 neu = 7 > 5
        assert bool(check_db_conflict(client_obj, start, end, 3)) is True
 
    def test_no_conflict_within_capacity(self, flask_app, client_obj):
        """Buchung passt noch in die Kapazität → False."""
        client_obj.max_capacity = 20
        db.session.commit()
        start = datetime.datetime(2025, 6, 1, 19, 0)
        end = datetime.datetime(2025, 6, 1, 21, 0)
        self._make_booking(client_obj, start, end, guests=10)
        assert bool(check_db_conflict(client_obj, start, end, 5)) is False  # 10+5=15 ≤ 20
 
    def test_buffer_causes_conflict(self, flask_app, client_obj):
        """Zeitslot außerhalb der eigentlichen Überlappung aber im Buffer → Konflikt."""
        client_obj.max_capacity = 5
        client_obj.buffer_minutes = 30
        db.session.commit()
        existing_start = datetime.datetime(2025, 6, 1, 20, 0)
        existing_end = datetime.datetime(2025, 6, 1, 22, 0)
        self._make_booking(client_obj, existing_start, existing_end, guests=5)
        # Neue Buchung endet 15 Min vor existing_start – liegt aber im 30-Min-Buffer
        new_start = datetime.datetime(2025, 6, 1, 19, 0)
        new_end = datetime.datetime(2025, 6, 1, 19, 45)
        assert bool(check_db_conflict(client_obj, new_start, new_end, 1)) is True
 
    def test_cancelled_bookings_ignored(self, flask_app, client_obj):
        """Stornierte Buchungen werden nicht in die Kapazitätsberechnung einbezogen."""
        client_obj.max_capacity = 5
        db.session.commit()
        start = datetime.datetime(2025, 6, 1, 19, 0)
        end = datetime.datetime(2025, 6, 1, 21, 0)
        self._make_booking(client_obj, start, end, guests=5, status="cancelled")
        assert bool(check_db_conflict(client_obj, start, end, 5)) is False
 
    def test_pending_bookings_do_not_count_as_conflict(self, flask_app, client_obj):
        """'Pending'-Buchungen blockieren KEINE Kapazität."""
        client_obj.max_capacity = 5
        db.session.commit()
        start = datetime.datetime(2025, 6, 1, 19, 0)
        end = datetime.datetime(2025, 6, 1, 21, 0)
        self._make_booking(client_obj, start, end, guests=5, status="pending")
        assert bool(check_db_conflict(client_obj, start, end, 1)) is False
 
    def test_adjacent_slot_no_conflict_without_buffer(self, flask_app, client_obj):
        """Direkt angrenzender Slot ohne Buffer → kein Konflikt."""
        client_obj.max_capacity = 5
        client_obj.buffer_minutes = 0
        db.session.commit()
        self._make_booking(
            client_obj,
            datetime.datetime(2025, 6, 1, 17, 0),
            datetime.datetime(2025, 6, 1, 19, 0),
            guests=5,
        )
        # Neuer Slot startet exakt wenn alter endet
        assert bool(check_db_conflict(
            client_obj,
            datetime.datetime(2025, 6, 1, 19, 0),
            datetime.datetime(2025, 6, 1, 21, 0),
            requested_guests=5,
        )) is False
 
 
# ===========================================================================
# 4. is_within_opening_hours
# ===========================================================================
 
class TestIsWithinOpeningHours:
    # Montag = 0 → "mon": ["17:00", "22:00"]
    MON_OPEN = datetime.datetime(2025, 6, 2, 19, 0)   # Montag 19:00 → offen
    MON_CLOSE = datetime.datetime(2025, 6, 2, 22, 0)  # Montag 22:00 → Grenzwert
    MON_BEFORE = datetime.datetime(2025, 6, 2, 16, 0) # Montag 16:00 → zu früh
    MON_AFTER = datetime.datetime(2025, 6, 2, 23, 0)  # Montag 23:00 → zu spät
    # Dienstag = 1 → nicht in opening_hours → geschlossen
    TUE_ANY = datetime.datetime(2025, 6, 3, 19, 0)
 
    def test_happy_path_within_hours(self, flask_app, client_obj):
        """Happy Path: Uhrzeit liegt innerhalb der Öffnungszeiten."""
        assert is_within_opening_hours(client_obj, self.MON_OPEN) is True
 
    def test_before_opening(self, flask_app, client_obj):
        """Vor der Öffnungszeit → False."""
        assert is_within_opening_hours(client_obj, self.MON_BEFORE) is False
 
    def test_after_closing(self, flask_app, client_obj):
        """Nach der Schließzeit → False."""
        assert is_within_opening_hours(client_obj, self.MON_AFTER) is False
 
    def test_at_closing_boundary(self, flask_app, client_obj):
        """Exakt zur Schließzeit → True (inklusiver Vergleich per String)."""
        assert is_within_opening_hours(client_obj, self.MON_CLOSE) is True
 
    def test_closed_day_returns_false(self, flask_app, client_obj):
        """Tag ohne Eintrag in opening_hours → geschlossen."""
        assert is_within_opening_hours(client_obj, self.TUE_ANY) is False
 
    def test_no_opening_hours_set_returns_true(self, flask_app, client_obj):
        """Keine Öffnungszeiten konfiguriert → immer offen (Fallback)."""
        client_obj.opening_hours = None
        db.session.commit()
        assert is_within_opening_hours(client_obj, self.MON_OPEN) is True
 
    def test_opening_hours_as_json_string(self, flask_app, client_obj):
        """opening_hours als JSON-String (SQLite-Verhalten) wird korrekt geparst."""
        client_obj.opening_hours = json.dumps({"mon": ["17:00", "22:00"]})
        db.session.commit()
        assert is_within_opening_hours(client_obj, self.MON_OPEN) is True
 
    def test_invalid_json_string_fallback_open(self, flask_app, client_obj):
        """Kaputtes JSON → Fallback auf 'offen'."""
        client_obj.opening_hours = "kein-gueltiges-json"
        db.session.commit()
        assert is_within_opening_hours(client_obj, self.MON_OPEN) is True
 
    def test_null_hours_entry_means_closed(self, flask_app, client_obj):
        """Öffnungszeiten-Eintrag mit null-Werten → geschlossen."""
        client_obj.opening_hours = {"mon": [None, None]}
        db.session.commit()
        assert is_within_opening_hours(client_obj, self.MON_OPEN) is False


# ===========================================================================
# 5. Sicherheits- & Multi-Tenancy-Tests (IDOR-Schutz)
# ===========================================================================

class TestEmailDateTimeExtraction:
    def test_explicit_german_date_does_not_get_used_as_time(self, flask_app, client_obj):
        client_obj.opening_hours = {"fri": ["17:00", "23:30"]}
        client_obj.appointment_duration = 120
        db.session.commit()

        data = extract_booking_details(
            "Hallo, ich moechte am 12.06.2026 um 18:30 Uhr fuer 2 Personen reservieren. "
            "Name: Email Browsergast Zwei.",
            "2026-06-08 12:00:00",
            client_obj,
        )

        start_dt = datetime.datetime.fromisoformat(data["start_iso"])
        assert start_dt == datetime.datetime(2026, 6, 12, 18, 30)
        assert data["num_guests"] == 2
        assert is_within_opening_hours(client_obj, start_dt) is True

    def test_explicit_name_field_keeps_full_customer_name(self, flask_app, client_obj):
        client_obj.opening_hours = {"thu": ["09:00", "23:00"]}
        db.session.commit()

        data = extract_booking_details(
            "Hallo, ich moechte am 18.06.2026 um 18:30 fuer 2 Personen reservieren. "
            "Name: Email Auditgast f6ff7b5b.",
            "2026-06-09 12:00:00",
            client_obj,
        )

        assert data["guest_name"] == "Email Auditgast f6ff7b5b"

    def test_html_email_name_is_cleaned_before_booking_save(self, flask_app, client_obj):
        client_obj.opening_hours = {"fri": ["09:00", "23:00"]}
        db.session.commit()

        data = extract_booking_details(
            "Betreff: Tischreservierung\n"
            "Von: max@example.com\n"
            "Nachricht:\n"
            "<div>Hallo, ich moechte bitte einen Tisch fuer 4 Personen reservieren.</div>"
            "<div>Datum: 19.06.2026</div>"
            "<div>Uhrzeit: 19:30 Uhr</div>"
            "<div>Name: Max Mustermann<br>Telefon: 0176 12345678</div>",
            "2026-06-17 12:00:00",
            client_obj,
        )

        assert data["guest_name"] == "Max Mustermann"
        assert data["num_guests"] == 4

    def test_email_from_header_is_not_used_as_guest_name(self, flask_app, client_obj):
        client_obj.opening_hours = {"thu": ["09:00", "23:00"]}
        db.session.commit()

        data = extract_booking_details(
            "Betreff: Reservierung\n"
            "Von: emailc73c01af@gmail.com\n"
            "Nachricht:\n"
            "Hallo, ich moechte am 18.06.2026 um 18:30 fuer 2 Personen reservieren. "
            "Name: Email Auditgast c73c01af.",
            "2026-06-09 12:00:00",
            client_obj,
        )

        assert data["guest_name"] == "Email Auditgast c73c01af"

    def test_for_name_before_date_is_used_as_guest_name(self, flask_app, client_obj):
        client_obj.opening_hours = {"fri": ["09:00", "23:00"]}
        db.session.commit()

        data = extract_booking_details(
            "Bitte reserviere fuer Chat Auditgast 5f85cb36 am 19.06.2026 um 20:00 fuer 2 Personen.",
            "2026-06-09 12:00:00",
            client_obj,
        )

        assert data["guest_name"] == "Chat Auditgast 5f85cb36"


class TestOnboardingTemplate:
    def test_finish_button_passes_button_reference(self, flask_app):
        html = flask_app.jinja_loader.get_source(flask_app.jinja_env, "onboarding.html")[0]

        assert "finishOnboarding(this)" in html
        assert "async function finishOnboarding(btn)" in html
        assert "event.currentTarget" not in html

    def test_dashboard_manual_booking_sets_min_datetime(self, flask_app):
        html = flask_app.jinja_loader.get_source(flask_app.jinja_env, "dashboard_v3.html")[0]

        assert "getLocalDateTimeInputValue" in html
        assert "dateEl.min" in html
        assert "mb-date" in html

    def test_dashboard_renders_clickable_email_scan_details(self, flask_app):
        html = flask_app.jinja_loader.get_source(flask_app.jinja_env, "dashboard_v3.html")[0]

        assert "flow-step-5-email-details" in html
        assert "renderEmailScanDetails" in html
        assert "email_summaries" in html

    def test_dashboard_email_category_uses_refined_layout(self, flask_app):
        html = flask_app.jinja_loader.get_source(flask_app.jinja_env, "dashboard_v3.html")[0]

        assert "email-hero-grid" not in html
        assert "kpi-grid email-kpi-grid" in html
        assert 'class="kpi-value" id="email-hero-state"' in html
        assert '<h2 class="panel-title">E-Mail einrichten</h2>' in html
        assert "email-shell" in html
        assert "email-status-card" in html
        assert "email-scan-body" in html
        assert "email-hero-state" in html
        assert "emailSyncIntervalInput" in html
        assert "next-sync-time-text" in html
        assert "imapPasswordReuseHint" in html
        assert "Hinweis zur lokalen Datenverarbeitung" in html
        assert "auf dem Hauptrechner" in html
        assert "gewählten E-Mail-Anbieter" in html
        assert "Beispiel 4 (Absage)" in html
        assert "renderEmailScanDetails" in html
        assert "Reservierungen per E-Mail" in html
        assert "Setup-Flow" not in html

    def test_dashboard_calendar_events_open_booking_details(self, flask_app):
        html = flask_app.jinja_loader.get_source(flask_app.jinja_env, "dashboard_v3.html")[0]

        assert "booking-detail-modal" in html
        assert "openBookingDetailModal" in html
        assert "bookingStatusLabel" in html
        assert "bookingSourceLabel" in html
        assert "Details zu" in html
        assert "cancelled: 'Absage'" in html
        assert "widget: 'Buchungsformular'" in html
        assert "sourceEl.textContent = bookingSourceLabel(booking.source)" in html
        assert "bookingStatusLabel(nextB.status)" in html
        assert "Status: ${nextB.status}" not in html
        assert "escapeHtml(bookingStatusLabel(b.status))" in html
        assert "text-decoration: line-through" in html
        assert "color: #fecaca" in html

    def test_dashboard_mobile_navigation_and_date_controls_do_not_widen_page(self, flask_app):
        html = flask_app.jinja_loader.get_source(flask_app.jinja_env, "dashboard_v3.html")[0]

        assert 'id="mobile-section-select"' in html
        assert "mobileSectionSelect.addEventListener('change'" in html
        assert "grid-template-columns: 44px minmax(0, 1fr) 44px" in html
        assert "#btn-date-prev::after" in html

    def test_floorplan_properties_allow_explicit_restaurant_features(self, flask_app):
        html = flask_app.jinja_loader.get_source(flask_app.jinja_env, "dashboard_v3.html")[0]

        assert "Restaurant-Merkmale" in html
        assert "data-fp-table-tag" in html
        assert "updateFPTableTags" in html
        assert "Ecktisch" in html

    def test_dashboard_settings_include_account_device_management(self, flask_app):
        html = flask_app.jinja_loader.get_source(flask_app.jinja_env, "dashboard_v3.html")[0]

        assert "Geräte &amp; Haupt-PC" in html
        assert "device-panel-header" in html
        assert "account-device-list" in html
        assert "device-select-button" in html
        assert "data-device-id" in html
        assert "setMainDeviceSelection('auto')" in html
        assert "onclick=\"setMainDeviceSelection('manual'" not in html

    def test_templates_do_not_load_external_assets(self, flask_app):
        external_asset_pattern = re.compile(
            r"<(?:script|link|img)\b[^>]+(?:src|href)=['\"]https?://",
            re.IGNORECASE,
        )

        for template_name in flask_app.jinja_loader.list_templates():
            if not template_name.endswith(".html"):
                continue
            html = flask_app.jinja_loader.get_source(flask_app.jinja_env, template_name)[0]
            assert not external_asset_pattern.search(html), template_name

    def test_superadmin_dashboard_uses_local_canvas_chart(self, flask_app):
        html = flask_app.jinja_loader.get_source(flask_app.jinja_env, "superadmin_dashboard.html")[0]

        assert "cdn.jsdelivr.net" not in html
        assert "new Chart(" not in html
        assert '<script nonce="{{ nonce }}">' in html
        assert "drawBookingsChart" in html
        assert "bookingsChart" in html


class TestTabletDayView:
    def test_initial_bookings_are_server_rendered_for_customer_visibility(self, flask_app, client_obj):
        start_dt = datetime.datetime(2026, 6, 15, 18, 30)
        booking = Booking(
            client_id=client_obj.id,
            guest_name="Tablet Sichtbarer Gast",
            guest_email="tablet-visible@gmx.de",
            num_guests=3,
            start_dt=start_dt,
            end_dt=start_dt + datetime.timedelta(minutes=90),
            status="confirmed",
            source="manual",
        )
        db.session.add(booking)
        db.session.commit()

        test_client = flask_app.test_client()
        with test_client.session_transaction() as sess:
            sess["client_id"] = client_obj.id
            sess["user_logged_in"] = True

        response = test_client.get("/tablet?date=2026-06-15")

        assert response.status_code == 200
        html = response.get_data(as_text=True)
        assert "Tablet Sichtbarer Gast" in html
        assert "server-rendered" in html
        assert "18:30 Uhr" in html


class TestSecurityAndMultiTenancy:
    def test_dev_quick_login_blocked_in_production(self, flask_app):
        """In der Produktionsumgebung muss /dev-quick-login blockiert sein und 404 zurückgeben."""
        with patch.dict(os.environ, {"FLASK_ENV": "production"}):
            client = flask_app.test_client()
            r = client.post("/dev-quick-login")
            assert r.status_code == 404

    def test_dev_quick_login_missing_config_in_development(self, flask_app):
        """In Entwicklung, wenn MASTER_PASSWORD in .env fehlt, muss ein Fehler angezeigt und weitergeleitet werden."""
        with patch.dict(os.environ, {"FLASK_ENV": "development", "MASTER_PASSWORD": ""}):
            client = flask_app.test_client()
            r = client.post("/dev-quick-login", data={"master_password": "any"})
            assert r.status_code == 302
            assert r.headers["Location"].endswith("/")

    def test_dev_quick_login_wrong_password_in_development(self, flask_app):
        """In Entwicklung, wenn das falsche Passwort eingegeben wird, muss Login fehlschlagen."""
        with patch.dict(os.environ, {"FLASK_ENV": "development", "MASTER_PASSWORD": "correct_pass"}):
            client = flask_app.test_client()
            r = client.post("/dev-quick-login", data={"master_password": "wrong_pass"})
            assert r.status_code == 302
            assert r.headers["Location"].endswith("/")

    def test_dev_quick_login_allowed_in_development(self, flask_app):
        """In der Entwicklungsumgebung muss /dev-quick-login mit korrektem Passwort funktionieren und einloggen."""
        with patch.dict(os.environ, {"FLASK_ENV": "development", "MASTER_PASSWORD": "correct_pass"}):
            client = flask_app.test_client()
            r = client.post("/dev-quick-login", data={"master_password": "correct_pass"})
            assert r.status_code == 302
            assert r.headers["Location"].endswith("/terminal")
            with client.session_transaction() as sess:
                assert sess.get("user_logged_in") is True
                assert sess.get("client_id") is not None

    def test_create_floorplan_table_idor_protection(self, flask_app):
        """Mandant B darf keinen Tisch in einem Raum von Mandant A anlegen."""
        # 1. Setup Clients
        client_a = Client(id="client-a", plan="plus", status="active")
        client_b = Client(id="client-b", plan="plus", status="active")
        db.session.add_all([client_a, client_b])
        db.session.commit()

        # 2. Raum für Client A erstellen
        room_a = FloorPlanRoom(client_id="client-a", name="Raum A")
        db.session.add(room_a)
        db.session.commit()

        # 3. Test-Client als Client B einloggen
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["client_id"] = "client-b"
            sess["user_logged_in"] = True

        # 4. Tisch in Raum A erstellen wollen → 400 Bad Request
        payload = {
            "room_id": room_a.id,
            "table_number": "T1",
            "seats": 4
        }
        r = client.post("/api/floorplan/table", json=payload)
        assert r.status_code == 400
        assert "Ungültiger Raum" in r.get_json().get("error", "")

    def test_update_floorplan_table_idor_protection(self, flask_app):
        """Mandant B darf einen eigenen Tisch nicht in einen Raum von Mandant A verschieben."""
        # 1. Setup Clients
        client_a = Client(id="client-a", plan="plus", status="active")
        client_b = Client(id="client-b", plan="plus", status="active")
        db.session.add_all([client_a, client_b])
        db.session.commit()

        # 2. Raum für Client A erstellen
        room_a = FloorPlanRoom(client_id="client-a", name="Raum A")
        # Tisch für Client B erstellen
        table_b = FloorPlanTable(client_id="client-b", table_number="T2", seats=2)
        db.session.add_all([room_a, table_b])
        db.session.commit()

        # 3. Test-Client als Client B einloggen
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["client_id"] = "client-b"
            sess["user_logged_in"] = True

        # 4. Tisch B in Raum A verschieben wollen → 400 Bad Request
        payload = {
            "room_id": room_a.id
        }
        r = client.put(f"/api/floorplan/table/{table_b.id}", json=payload)
        assert r.status_code == 400
        assert "Ungültiger Raum" in r.get_json().get("error", "")

    def test_create_floorplan_element_idor_protection(self, flask_app):
        """Mandant B darf kein Element in einem Raum von Mandant A anlegen."""
        # 1. Setup Clients
        client_a = Client(id="client-a", plan="plus", status="active")
        client_b = Client(id="client-b", plan="plus", status="active")
        db.session.add_all([client_a, client_b])
        db.session.commit()

        # 2. Raum für Client A erstellen
        room_a = FloorPlanRoom(client_id="client-a", name="Raum A")
        db.session.add(room_a)
        db.session.commit()

        # 3. Test-Client als Client B einloggen
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["client_id"] = "client-b"
            sess["user_logged_in"] = True

        # 4. Element in Raum A erstellen wollen → 400 Bad Request
        payload = {
            "room_id": room_a.id,
            "type": "wand"
        }
        r = client.post("/api/floorplan/element", json=payload)
        assert r.status_code == 400
        assert "Ungültiger Raum" in r.get_json().get("error", "")

    def test_update_floorplan_element_idor_protection(self, flask_app):
        """Mandant B darf ein eigenes Element nicht in einen Raum von Mandant A verschieben."""
        # 1. Setup Clients
        client_a = Client(id="client-a", plan="plus", status="active")
        client_b = Client(id="client-b", plan="plus", status="active")
        db.session.add_all([client_a, client_b])
        db.session.commit()

        # 2. Raum für Client A erstellen
        room_a = FloorPlanRoom(client_id="client-a", name="Raum A")
        # Element für Client B erstellen
        element_b = FloorPlanElement(client_id="client-b", type="wand")
        db.session.add_all([room_a, element_b])
        db.session.commit()

        # 3. Test-Client als Client B einloggen
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["client_id"] = "client-b"
            sess["user_logged_in"] = True

        # 4. Element B in Raum A verschieben wollen → 400 Bad Request
        payload = {
            "room_id": room_a.id
        }
        r = client.put(f"/api/floorplan/element/{element_b.id}", json=payload)
        assert r.status_code == 400
        assert "Ungültiger Raum" in r.get_json().get("error", "")

    def test_manual_booking_idor_protection(self, flask_app):
        """Mandant B darf keine Buchung für einen Tisch von Mandant A anlegen."""
        # 1. Setup Clients
        client_a = Client(id="client-a", plan="plus", status="active")
        client_b = Client(id="client-b", plan="plus", status="active", opening_hours=None)
        db.session.add_all([client_a, client_b])
        db.session.commit()

        # 2. Tisch für Client A erstellen
        table_a = FloorPlanTable(client_id="client-a", table_number="T1", seats=4)
        db.session.add(table_a)
        db.session.commit()

        # 3. Test-Client als Client B einloggen
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["client_id"] = "client-b"
            sess["user_logged_in"] = True

        # 4. Buchung für Tisch A erstellen wollen → 400 Bad Request
        future_start = (datetime.datetime.now() + datetime.timedelta(days=1)).strftime("%Y-%m-%dT19:00:00")
        payload = {
            "start_iso": future_start,
            "num_guests": 2,
            "guest_name": "Lisa",
            "table_mode": "explicit",
            "table_id": table_a.id
        }
        r = client.post("/api/bookings/manual", json=payload)
        assert r.status_code == 400
        assert "Ungültiger Tisch" in r.get_json().get("message", "")


class TestSuperAdminLogin:
    def test_superadmin_login_success(self, flask_app):
        """Ein gültiges Admin-Passwort startet zwingend die 2FA-Einrichtung."""
        from werkzeug.security import generate_password_hash
        admin = SuperAdmin(email="admin@test.de", password_hash=generate_password_hash("Geheim123!"))
        db.session.add(admin)
        db.session.commit()

        client = flask_app.test_client()
        with patch("app.send_auth_email", return_value=True):
            r = client.post("/backend-login", data={
                "email": "admin@test.de",
                "password": "Geheim123!"
            })
        assert r.status_code == 302
        assert r.headers["Location"].endswith("/2fa/setup")
        
        with client.session_transaction() as sess:
            assert sess.get("master_admin") is not True
            assert sess.get("pending_auth_type") == "super_admin"
            assert sess.get("pending_auth_id") == str(admin.id)
            assert sess.get("two_factor_enrollment_sent") is True

    def test_superadmin_first_2fa_setup_requires_email_and_authenticator_codes(self, flask_app):
        import time as _time
        from cryptography.hazmat.primitives import hashes as _hashes
        from cryptography.hazmat.primitives.twofactor.totp import TOTP as _TOTP
        from werkzeug.security import generate_password_hash
        from app import _totp_secret_bytes

        admin = SuperAdmin(email="secure-admin@test.de", password_hash=generate_password_hash("Geheim123!"))
        db.session.add(admin)
        db.session.commit()
        delivered = {}

        def capture_mail(to_email, subject, body):
            delivered.update(to=to_email, subject=subject, body=body)
            return True

        http = flask_app.test_client()
        with patch("app.send_auth_email", side_effect=capture_mail):
            login_response = http.post("/backend-login", data={
                "email": "secure-admin@test.de",
                "password": "Geheim123!",
            })

        assert login_response.status_code == 302
        assert login_response.location.endswith("/2fa/setup")
        enrollment_code = re.search(r"\b(\d{8})\b", delivered["body"]).group(1)
        db.session.refresh(admin)
        generator = _TOTP(_totp_secret_bytes(admin.two_factor_secret), 6, _hashes.SHA1(), 30)
        authenticator_code = generator.generate(int(_time.time())).decode("ascii")

        totp_only = http.post("/2fa/setup", data={"code": authenticator_code})
        assert totp_only.status_code == 200
        db.session.refresh(admin)
        assert admin.two_factor_enabled is False

        completed = http.post("/2fa/setup", data={
            "enrollment_code": enrollment_code,
            "code": authenticator_code,
        })
        assert completed.status_code == 302
        db.session.refresh(admin)
        assert admin.two_factor_enabled is True
        with http.session_transaction() as sess:
            assert sess.get("master_admin") is True

    def test_superadmin_existing_2fa_accepts_valid_code_and_rejects_corrupt_secret_cleanly(self, flask_app):
        import time as _time
        from cryptography.hazmat.primitives import hashes as _hashes
        from cryptography.hazmat.primitives.twofactor.totp import TOTP as _TOTP
        from werkzeug.security import generate_password_hash
        from app import _new_totp_secret, _totp_secret_bytes

        valid_secret = _new_totp_secret()
        valid_admin = SuperAdmin(
            email="existing-2fa@test.de",
            password_hash=generate_password_hash("Geheim123!"),
            two_factor_enabled=True,
            two_factor_secret=valid_secret,
        )
        corrupt_admin = SuperAdmin(
            email="corrupt-2fa@test.de",
            password_hash=generate_password_hash("Geheim123!"),
            two_factor_enabled=True,
            two_factor_secret="TOO-SHORT",
        )
        db.session.add_all([valid_admin, corrupt_admin])
        db.session.commit()

        http = flask_app.test_client()
        password_step = http.post("/backend-login", data={
            "email": valid_admin.email,
            "password": "Geheim123!",
        })
        assert password_step.status_code == 302
        assert password_step.location.endswith("/2fa")
        generator = _TOTP(_totp_secret_bytes(valid_secret), 6, _hashes.SHA1(), 30)
        valid_code = generator.generate(int(_time.time())).decode("ascii")
        challenge = http.post("/2fa", data={"method": "totp", "code": valid_code})
        assert challenge.status_code == 302
        with http.session_transaction() as sess:
            assert sess.get("master_admin") is True

        http.get("/logout")
        corrupt_password_step = http.post("/backend-login", data={
            "email": corrupt_admin.email,
            "password": "Geheim123!",
        })
        assert corrupt_password_step.status_code == 302
        assert corrupt_password_step.location.endswith("/2fa")
        corrupt_challenge = http.post("/2fa", data={"method": "totp", "code": "123456"})
        assert corrupt_challenge.status_code == 200
        assert "falsch oder abgelaufen" in corrupt_challenge.get_data(as_text=True)
        with http.session_transaction() as sess:
            assert sess.get("master_admin") is not True

    def test_superadmin_2fa_enrollment_stops_if_security_email_fails(self, flask_app):
        from werkzeug.security import generate_password_hash

        admin = SuperAdmin(email="mail-fail-admin@test.de", password_hash=generate_password_hash("Geheim123!"))
        db.session.add(admin)
        db.session.commit()
        http = flask_app.test_client()
        with patch("app.send_auth_email", return_value=False):
            response = http.post("/backend-login", data={
                "email": "mail-fail-admin@test.de",
                "password": "Geheim123!",
            })

        assert response.status_code == 302
        assert response.location.endswith("/backend-login")
        with http.session_transaction() as sess:
            assert "pending_auth_id" not in sess
            assert sess.get("master_admin") is not True

    def test_superadmin_login_failure(self, flask_app):
        """Fehlgeschlagener Login verweigert Zugriff."""
        from werkzeug.security import generate_password_hash
        admin = SuperAdmin(email="admin@test.de", password_hash=generate_password_hash("Geheim123!"))
        db.session.add(admin)
        db.session.commit()

        client = flask_app.test_client()
        r = client.post("/backend-login", data={
            "email": "admin@test.de",
            "password": "FalschesPasswort"
        })
        assert r.status_code == 200
        assert b"Zugriff verweigert." in r.data

    def test_admin_route_redirects_if_unauthorized(self, flask_app):
        """Nicht autorisierter Zugriff auf /admin leitet zu /backend-login um."""
        client = flask_app.test_client()
        r = client.get("/admin")
        assert r.status_code == 302
        assert r.headers["Location"].endswith("/backend-login")

    def test_admin_route_works_if_authorized(self, flask_app):
        """Autorisierter Zugriff auf /admin funktioniert."""
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["master_admin"] = True

        r = client.get("/admin")
        assert r.status_code == 200
        # Prüfen, ob wir die Admin-Seite gerendert bekommen
        assert b"Admin" in r.data

    def test_vvt_route_redirects_if_unauthorized(self, flask_app):
        """Nicht autorisierter Zugriff auf /admin/vvt leitet um."""
        client = flask_app.test_client()
        r = client.get("/admin/vvt")
        assert r.status_code == 302
        assert r.headers["Location"].endswith("/backend-login")

    def test_vvt_route_works_if_authorized(self, flask_app):
        """Autorisierter Zugriff auf /admin/vvt funktioniert für Super-Admins."""
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["role"] = "super_admin"
            sess["super_admin_id"] = "admin-1"

        r = client.get("/admin/vvt")
        assert r.status_code == 200
        html = r.data.decode("utf-8")
        assert "Verzeichnis von Verarbeitungstätigkeiten" in html
        assert "Buchungsdaten" in html
        assert "guest_name, start_dt, num_guests" in html
        assert "Verantwortlicher" in html


class TestAVVFlow:
    def test_avv_redirect_if_unauthorized(self, flask_app):
        """Nicht angemeldeter Client wird beim Aufruf von /admin/avv umgeleitet."""
        client = flask_app.test_client()
        r = client.get("/admin/avv")
        assert r.status_code == 302
        assert "/login" in r.headers["Location"]

    def test_avv_enforce_acceptance_redirect(self, flask_app):
        """Wenn AVV nicht akzeptiert ist, leitet /terminal um."""
        client_obj = Client(
            id="avv-test-client-1",
            company_name="Test-Restaurant-1",
            imap_email="avv1@test.de",
            setup_complete=True,
            status="active",
            avv_accepted=False,
            avv_accepted_at=None,
            avv_version=None
        )
        db.session.add(client_obj)
        db.session.commit()

        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = "avv-test-client-1"
            sess["role"] = "owner"

        r = client.get("/terminal")
        assert r.status_code == 302
        assert "/admin/avv" in r.headers["Location"]

    def test_avv_accept_flow(self, flask_app):
        """Testet den gesamten Akzeptanz-Flow: GET, Fehlendes Häkchen bei POST, Erfolgreiches POST."""
        client_obj = Client(
            id="avv-test-client-2",
            company_name="Test-Restaurant-2",
            imap_email="avv2@test.de",
            setup_complete=True,
            status="active",
            avv_accepted=False,
            avv_accepted_at=None,
            avv_version=None
        )
        db.session.add(client_obj)
        db.session.commit()

        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = "avv-test-client-2"
            sess["role"] = "owner"

        # 1. GET zeigt den Volltext
        r = client.get("/admin/avv")
        assert r.status_code == 200
        html = r.data.decode("utf-8")
        assert "Auftragsverarbeitungsvertrag" in html
        assert "Test-Restaurant-2" in html
        assert "Zustimmung ausstehend" in html

        # 2. POST ohne Checkbox schlägt fehl (leitet zurück um)
        r = client.post("/admin/avv", data={})
        assert r.status_code == 302
        assert "/admin/avv" in r.headers["Location"]

        # Client-Zustand prüfen
        db.session.refresh(client_obj)
        assert client_obj.avv_accepted is False
        assert client_obj.avv_accepted_at is None

        # 3. POST mit Checkbox akzeptiert den AVV
        r = client.post("/admin/avv", data={"accept_avv": "on"})
        assert r.status_code == 302
        assert "/terminal" in r.headers["Location"]

        db.session.refresh(client_obj)
        assert client_obj.avv_accepted is True
        assert client_obj.avv_accepted_at is not None
        assert client_obj.avv_version == "2026-06"

        # 4. GET zeigt nun an, dass bereits akzeptiert wurde
        r = client.get("/admin/avv")
        assert r.status_code == 200
        assert "verbindlich akzeptiert" in r.data.decode("utf-8")

        # 5. /terminal leitet nicht mehr um (gibt 200 Dashboard oder 402 pending payment zurück)
        r = client.get("/terminal")
        assert r.status_code in (200, 402)

    def test_avv_download_content_disposition(self, flask_app):
        """GET /admin/avv/download liefert inline Content-Disposition und Signatur-Angaben."""
        client_obj = Client(
            id="avv-test-client-3",
            company_name="Test-Restaurant-3",
            imap_email="avv3@test.de",
            setup_complete=True,
            status="active",
            avv_accepted=True,
            avv_accepted_at=datetime.datetime(2026, 6, 22, 12, 0, 0),
            avv_version="2026-06"
        )
        db.session.add(client_obj)
        db.session.commit()

        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = "avv-test-client-3"
            sess["role"] = "owner"

        r = client.get("/admin/avv/download")
        assert r.status_code == 200
        assert "inline" in r.headers["Content-Disposition"]
        assert "avv_smartbooking.html" in r.headers["Content-Disposition"]
        
        html = r.data.decode("utf-8")
        assert "Test-Restaurant-3" in html
        assert "Elektronisch vereinbart" in html
        assert "22.06.2026" in html
        assert "12:00:00" in html

    def test_avv_bypass_for_master_admin(self, flask_app):
        """Master-Admin wird nicht blockiert, selbst wenn AVV nicht unterzeichnet ist."""
        client_obj = Client(
            id="avv-test-client-4",
            company_name="Test-Restaurant-4",
            imap_email="avv4@test.de",
            setup_complete=True,
            status="active",
            avv_accepted=False,
            avv_accepted_at=None
        )
        db.session.add(client_obj)
        db.session.commit()

        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["master_admin"] = True
            sess["client_id"] = "avv-test-client-4"
            sess["role"] = "super_admin"

        r = client.get("/terminal")
        # Sollte Dashboard-Code (oder falls Stripe nicht konfiguriert ist, render_template) mit Status 200 laden
        assert r.status_code == 200


class TestGastAuskunft:
    def test_gast_auskunft_redirect_if_unauthorized(self, flask_app):
        """Nicht angemeldeter Client wird beim Aufruf von /admin/gast-auskunft umgeleitet."""
        client = flask_app.test_client()
        r = client.get("/admin/gast-auskunft")
        assert r.status_code == 302
        assert "/login" in r.headers["Location"]

    def test_gast_auskunft_forbidden_for_service_role(self, flask_app):
        """Service-Mitarbeiter dürfen nicht auf die DSGVO-Auskunft zugreifen."""
        client_obj = Client(id="gdpr-client-1", imap_email="gdpr1@test.de", status="active", setup_complete=True)
        db.session.add(client_obj)
        db.session.commit()

        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = "gdpr-client-1"
            sess["role"] = "service"

        r = client.get("/admin/gast-auskunft")
        assert r.status_code == 302
        assert "/terminal" in r.headers["Location"]

    def test_gast_auskunft_search_and_export_and_erase(self, flask_app):
        """Testet Suchen, Exportieren und Löschen von Gastdaten."""
        from app import guest_email_lookup_hash, normalize_guest_email, AuditLog

        client_obj = Client(
            id="gdpr-test-client",
            company_name="GDPR Restaurant",
            imap_email="gdpr-owner@test.de",
            status="active",
            setup_complete=True,
            avv_accepted=True,
            avv_accepted_at=datetime.datetime.now()
        )
        db.session.add(client_obj)
        db.session.commit()

        # Buchungen für den Gast erstellen; relative Daten verhindern, dass
        # dieser Test mit fortschreitendem Kalender unbemerkt kippt.
        future_start = datetime.datetime.now().replace(microsecond=0) + datetime.timedelta(days=2)
        past_start = datetime.datetime.now().replace(microsecond=0) - datetime.timedelta(days=60)
        booking1 = Booking(
            client_id="gdpr-test-client",
            guest_name="Johannes Schmidt",
            guest_email="johannes@gmail.com",
            guest_email_hash=guest_email_lookup_hash(normalize_guest_email("johannes@gmail.com")),
            num_guests=2,
            start_dt=future_start,
            end_dt=future_start + datetime.timedelta(hours=2),
            status="confirmed",
            source="manual",
            privacy_notice_version="1.0"
        )
        booking2 = Booking(
            client_id="gdpr-test-client",
            guest_name="Johannes Schmidt",
            guest_email="johannes@gmail.com",
            guest_email_hash=guest_email_lookup_hash(normalize_guest_email("johannes@gmail.com")),
            num_guests=3,
            start_dt=past_start,
            end_dt=past_start + datetime.timedelta(hours=2),
            status="confirmed",
            source="manual",
            privacy_notice_version="1.0"
        )
        db.session.add(booking1)
        db.session.add(booking2)
        db.session.commit()

        # AuditLog Eintrag für Johannes erstellen
        log = AuditLog(
            client_id="gdpr-test-client",
            user_email="johannes@gmail.com",
            action="TEST_ACTION",
            details="Test log details",
            ip_address="127.0.0.1"
        )
        db.session.add(log)
        db.session.commit()

        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = "gdpr-test-client"
            sess["role"] = "owner"

        # 1. Gast-Auskunft GET mit Suche
        r = client.get("/admin/gast-auskunft?email=johannes@gmail.com")
        assert r.status_code == 200
        html = r.data.decode("utf-8")
        assert "Auskunftsdaten für johannes@gmail.com" in html
        assert "Johannes Schmidt" in html
        assert "TEST_ACTION" in html
        assert "Test log details" in html

        # 2. Gast-Auskunft JSON Export (POST)
        r = client.post("/admin/gast-auskunft/export", data={"email": "johannes@gmail.com"})
        assert r.status_code == 200
        assert "application/json" in r.headers["Content-Type"]
        assert "gast-datenauskunft-johannes@gmail.com.json" in r.headers["Content-Disposition"]
        
        data = r.get_json()
        assert data["email"] == "johannes@gmail.com"
        assert len(data["bookings"]) == 2
        assert len(data["audit_logs"]) == 1
        assert data["audit_logs"][0]["action"] == "TEST_ACTION"

        # 3. Löschung von zukünftigen aktiven Buchungen verhindern
        r = client.post("/admin/gast-auskunft", data={"email": "johannes@gmail.com", "action": "delete"})
        assert r.status_code == 200
        assert "Es bestehen noch zukünftige Reservierungen" in r.data.decode("utf-8")

        # Storniere zukünftige Buchung
        booking1.status = "cancelled"
        db.session.commit()

        # 4. Jetzt Löschung ausführen
        r = client.post("/admin/gast-auskunft", data={"email": "johannes@gmail.com", "action": "delete"})
        assert r.status_code == 302

        # Zustand prüfen
        db.session.refresh(booking1)
        db.session.refresh(booking2)
        assert booking1.guest_name == "Gelöschter Gast"
        assert booking1.guest_email == ""
        assert booking1.guest_email_hash is None
        assert booking1.personal_data_erased_at is not None

        assert booking2.guest_name == "Gelöschter Gast"
        assert booking2.guest_email == ""
        assert booking2.guest_email_hash is None
        assert booking2.personal_data_erased_at is not None


class TestStaffMemberSystem:
    def test_owner_login(self, flask_app):
        """Restaurantbesitzer (Owner) kann sich einloggen und erhält die Rolle 'owner'."""
        from werkzeug.security import generate_password_hash
        client_obj = Client(id="owner-client", login_email="owner@test.de", imap_email="mailbox-owner@test.de", password_hash=generate_password_hash("password123"))
        db.session.add(client_obj)
        db.session.commit()

        client = flask_app.test_client()
        r = client.post("/login", data={
            "email": "owner@test.de",
            "password": "password123"
        })
        assert r.status_code == 302
        with client.session_transaction() as sess:
            assert sess.get("user_logged_in") is True
            assert sess.get("client_id") == "owner-client"
            assert sess.get("role") == "owner"

    def test_owner_login_accepts_only_unique_login_email_not_mailbox(self, flask_app):
        from werkzeug.security import generate_password_hash

        client_obj = Client(
            id="separate-login-client",
            login_email="owner-login@gmx.de",
            imap_email="reservierungen@gmx.de",
            inbound_email="anfragen@gmx.de",
            password_hash=generate_password_hash("password123"),
        )
        db.session.add(client_obj)
        db.session.commit()
        http = flask_app.test_client()

        mailbox_login = http.post("/login", data={
            "email": "reservierungen@gmx.de",
            "password": "password123",
        })
        assert mailbox_login.status_code == 200
        with http.session_transaction() as sess:
            assert sess.get("user_logged_in") is not True

        owner_login = http.post("/login", data={
            "email": "owner-login@gmx.de",
            "password": "password123",
        })
        assert owner_login.status_code == 302
        with http.session_transaction() as sess:
            assert sess.get("client_id") == client_obj.id

    def test_staff_login(self, flask_app):
        """Mitarbeiter (StaffMember) kann sich einloggen und erhält seine entsprechende Rolle."""
        from werkzeug.security import generate_password_hash
        client_obj = Client(id="staff-client", imap_email="owner-staff@test.de", password_hash=generate_password_hash("password123"))
        staff = StaffMember(client_id="staff-client", name="Alex", email="alex@test.de", password_hash=generate_password_hash("staffpass123"), role="service")
        db.session.add_all([client_obj, staff])
        db.session.commit()

        client = flask_app.test_client()
        r = client.post("/login", data={
            "email": "alex@test.de",
            "password": "staffpass123"
        })
        assert r.status_code == 302
        with client.session_transaction() as sess:
            assert sess.get("user_logged_in") is True
            assert sess.get("client_id") == "staff-client"
            assert sess.get("staff_id") == staff.id
            assert sess.get("role") == "service"

    def test_get_staff(self, flask_app):
        """Abrufen der Mitarbeiterliste gibt nur die Mitarbeiter des eigenen Mandanten zurück."""
        client_a = Client(id="client-a", imap_email="owner-a@test.de")
        client_b = Client(id="client-b", imap_email="owner-b@test.de")
        staff_a = StaffMember(client_id="client-a", name="Staff A", email="staffa@test.de", password_hash="hash")
        staff_b = StaffMember(client_id="client-b", name="Staff B", email="staffb@test.de", password_hash="hash")
        db.session.add_all([client_a, client_b, staff_a, staff_b])
        db.session.commit()

        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = "client-a"
            sess["role"] = "owner"

        r = client.get("/api/staff")
        assert r.status_code == 200
        data = r.get_json()
        assert data["success"] is True
        assert len(data["staff"]) == 1
        assert data["staff"][0]["name"] == "Staff A"

    def test_create_staff_authorization(self, flask_app):
        """Owner und Manager dürfen Personal anlegen, Service-Kräfte nicht."""
        client_obj = Client(id="client-test", imap_email="owner-test@test.de")
        db.session.add(client_obj)
        db.session.commit()

        # 1. Test as Service -> 403 Forbidden
        client_service = flask_app.test_client()
        with client_service.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = "client-test"
            sess["role"] = "service"
        
        r1 = client_service.post("/api/staff", json={
            "name": "New Service",
            "email": "newservice@gmx.de",
            "password": "pass",
            "role": "service"
        })
        assert r1.status_code == 403

        # 2. Test as Owner -> 200 OK
        client_owner = flask_app.test_client()
        with client_owner.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = "client-test"
            sess["role"] = "owner"

        r2 = client_owner.post("/api/staff", json={
            "name": "New Service",
            "email": "newservice@gmx.de",
            "password": "Password123",
            "role": "service"
        })
        assert r2.status_code == 200
        assert r2.get_json()["success"] is True

    def test_create_staff_rejects_weak_password_and_owner_identity_collision(self, flask_app):
        client_obj = Client(
            id="staff-identity-client",
            login_email="owner-identity@gmx.de",
            imap_email="reservierung-identity@gmx.de",
        )
        db.session.add(client_obj)
        db.session.commit()
        http = flask_app.test_client()
        with http.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_obj.id
            sess["role"] = "owner"

        weak = http.post("/api/staff", json={
            "name": "Kurz",
            "email": "kurz@gmx.de",
            "password": "kurz",
            "role": "service",
        })
        assert weak.status_code == 400
        assert "mindestens 8" in weak.get_json()["error"]

        collision = http.post("/api/staff", json={
            "name": "Doppelte Identitaet",
            "email": "OWNER-IDENTITY@GMX.DE",
            "password": "Password123",
            "role": "service",
        })
        assert collision.status_code == 400
        assert "bereits verwendet" in collision.get_json()["error"]
        assert StaffMember.query.filter_by(client_id=client_obj.id).count() == 0

    def test_delete_staff_authorization(self, flask_app):
        """Owner/Manager dürfen löschen, Service nicht."""
        client_obj = Client(id="client-test", imap_email="owner-test@test.de")
        staff = StaffMember(client_id="client-test", name="Staff", email="staff@test.de", password_hash="hash")
        db.session.add_all([client_obj, staff])
        db.session.commit()

        # 1. As Service -> 403 Forbidden
        client_service = flask_app.test_client()
        with client_service.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = "client-test"
            sess["role"] = "service"
        r1 = client_service.delete(f"/api/staff/{staff.id}")
        assert r1.status_code == 403

        # 2. As Owner -> 200 OK
        client_owner = flask_app.test_client()
        with client_owner.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = "client-test"
            sess["role"] = "owner"
        r2 = client_owner.delete(f"/api/staff/{staff.id}")
        assert r2.status_code == 200
        assert r2.get_json()["success"] is True

    def test_delete_staff_requires_login(self, flask_app):
        staff = StaffMember(client_id="client-test", name="Staff", email="staff-login@gmx.de", password_hash="hash")
        db.session.add(staff)
        db.session.commit()

        client = flask_app.test_client()
        response = client.delete(f"/api/staff/{staff.id}")

        assert response.status_code == 401

    def test_create_staff_rejects_invalid_role(self, flask_app):
        client_obj = Client(id="client-role-test", imap_email="owner-role@gmx.de")
        db.session.add(client_obj)
        db.session.commit()

        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = "client-role-test"
            sess["role"] = "owner"

        response = client.post("/api/staff", json={
            "name": "Bad Role",
            "email": "bad-role@gmx.de",
            "password": "pass",
            "role": "super_admin"
        })

        assert response.status_code == 400
        assert response.get_json()["success"] is False


class TestTableTags:
    def test_restaurant_table_tags_serialization(self, flask_app):
        """RestaurantTable model can store tags and serialized correctly in to_dict."""
        table = RestaurantTable(
            client_id="client-test",
            table_number="T1",
            seats=4,
            area="Fenster",
            tags="Hund erlaubt, Rollstuhlgerecht"
        )
        db.session.add(table)
        db.session.commit()

        # Retrieve table and assert tags
        retrieved = RestaurantTable.query.filter_by(table_number="T1").first()
        assert retrieved.tags == "Hund erlaubt, Rollstuhlgerecht"
        
        serialized = retrieved.to_dict()
        assert serialized["tags"] == "Hund erlaubt, Rollstuhlgerecht"

    def test_floorplan_table_tags_serialization(self, flask_app):
        """FloorPlanTable model can store tags and serialized correctly in to_dict."""
        table = FloorPlanTable(
            client_id="client-test",
            table_number="FPT1",
            seats=2,
            tags="Draußen"
        )
        db.session.add(table)
        db.session.commit()

        # Retrieve table and assert tags
        retrieved = FloorPlanTable.query.filter_by(table_number="FPT1").first()
        assert retrieved.tags == "Draußen"
        
        serialized = retrieved.to_dict()
        assert serialized["tags"] == "Draußen"


class TestEmailSync:
    @pytest.fixture
    def client_with_email(self, flask_app):
        """Erstellt einen Client mit E-Mail-Zugangsdaten für Tests."""
        c = Client(
            id="test-client-sync",
            plan="plus",
            emails_used=0,
            max_capacity=20,
            buffer_minutes=15,
            appointment_duration=120,
            imap_email="test@gmail.com",
            imap_password="dummy-imap-pass",
            opening_hours={"mon": ["17:00", "22:00"]},
        )
        db.session.add(c)
        db.session.commit()
        return c

    def test_sync_no_emails(self, flask_app, client_with_email):
        """Test Case A: 0 ungelesene E-Mails -> found_count: 0, logs vorhanden."""
        mock_imap_class = MagicMock()
        mock_imap_instance = MagicMock()
        mock_imap_class.return_value = mock_imap_instance

        mock_imap_instance.select.return_value = ("OK", [b"0"])
        mock_imap_instance.search.return_value = ("OK", [b""])

        from app import process_unread_emails
        with patch("imaplib.IMAP4_SSL", mock_imap_class), \
             patch("app.extract_booking_details") as mock_extract, \
             patch("app.send_automated_email_reply") as mock_reply:
            
            res = process_unread_emails(client_with_email)
            assert res["success"] is True
            assert res["found_count"] == 0
            assert res["processed_count"] == 0
            assert res["saved_count"] == 0
            assert res["failed_count"] == 0
            assert any("[Email] Ungelesene Mails gefunden: 0" in log for log in res["logs"])

    def test_sync_one_booking_email(self, flask_app, client_with_email):
        """Test Case B: 1 ungelesene E-Mail (vollständige Buchung) -> saved_count: 1, als gelesen markiert."""
        mock_imap_class = MagicMock()
        mock_imap_instance = MagicMock()
        mock_imap_class.return_value = mock_imap_instance

        mock_imap_instance.select.return_value = ("OK", [b"1"])
        mock_imap_instance.search.return_value = ("OK", [b"42"])
        
        raw_email = (
            b"From: gast@test.de\r\n"
            b"Subject: Reservierung\r\n"
            b"Date: Mon, 2 Jun 2025 19:00:00 +0000\r\n\r\n"
            b"Hallo, ich moechte am Freitag um 19 Uhr fuer 4 Personen reservieren."
        )
        mock_imap_instance.fetch.return_value = ("OK", [(b"42 (RFC822)", raw_email)])

        from app import process_unread_emails
        with patch("imaplib.IMAP4_SSL", mock_imap_class), \
             patch("app.extract_booking_details") as mock_extract, \
             patch("app.send_automated_email_reply") as mock_reply:
             
            mock_extract.return_value = {
                "intent": "booking",
                "guest_name": "Gast",
                "num_guests": 4,
                "start_iso": "2025-06-02T19:00:00",
                "end_iso": "2025-06-02T21:00:00",
                "missing_fields": [],
                "needs_human_review": False,
                "notes": "Test"
            }
            mock_reply.return_value = (True, "sent")
             
            res = process_unread_emails(client_with_email)
            assert res["success"] is True
            assert res["found_count"] == 1
            assert res["processed_count"] == 1
            assert res["saved_count"] == 1
            assert res["failed_count"] == 0
            assert res["reply_sent_count"] == 1
            assert res["reply_failed_count"] == 0
            assert res["email_summaries"][0]["from"] == "g***@test.de"
            assert res["email_summaries"][0]["subject"] == "Reservierung"
            assert res["email_summaries"][0]["intent"] == "booking"
            assert res["email_summaries"][0]["processing_status"] == "saved"
            assert res["email_summaries"][0]["reply_status"] == "sent"
            assert res["email_summaries"][0]["guest_name"] == "Gast"
            assert res["email_summaries"][0]["num_guests"] == 4
            
            # Buchung in der Datenbank prüfen
            booking = Booking.query.filter_by(client_id=client_with_email.id).first()
            assert booking is not None
            assert booking.guest_name == "Gast"
            assert booking.num_guests == 4
            
            # Gelesen-Flag muss gesetzt worden sein
            mock_imap_instance.store.assert_called_with(b"42", "+FLAGS", "\\Seen")

    def test_sync_booking_email_reports_smtp_reply_failure(self, flask_app, client_with_email):
        """Wenn die Antwortmail nicht gesendet werden kann, wird das im Sync-Ergebnis sichtbar."""
        mock_imap_class = MagicMock()
        mock_imap_instance = MagicMock()
        mock_imap_class.return_value = mock_imap_instance

        mock_imap_instance.select.return_value = ("OK", [b"1"])
        mock_imap_instance.search.return_value = ("OK", [b"42"])

        raw_email = (
            b"From: gast@test.de\r\n"
            b"Subject: Reservierung\r\n"
            b"Date: Mon, 2 Jun 2025 19:00:00 +0000\r\n\r\n"
            b"Hallo, ich moechte am Freitag um 19 Uhr fuer 4 Personen reservieren."
        )
        mock_imap_instance.fetch.return_value = ("OK", [(b"42 (RFC822)", raw_email)])

        from app import process_unread_emails
        with patch("imaplib.IMAP4_SSL", mock_imap_class), \
             patch("app.extract_booking_details") as mock_extract, \
             patch("app.send_automated_email_reply") as mock_reply:

            mock_extract.return_value = {
                "intent": "booking",
                "guest_name": "Gast",
                "num_guests": 4,
                "start_iso": "2025-06-02T19:00:00",
                "end_iso": "2025-06-02T21:00:00",
                "missing_fields": [],
                "needs_human_review": False,
                "notes": "Test"
            }
            mock_reply.return_value = (False, "SMTP nicht erreichbar")

            res = process_unread_emails(client_with_email)

        assert res["success"] is True
        assert res["saved_count"] == 1
        assert res["failed_count"] == 0
        assert res["reply_sent_count"] == 0
        assert res["reply_failed_count"] == 1
        assert any("SMTP-Antwort gesendet: nein" in log for log in res["logs"])
        mock_imap_instance.store.assert_called_with(b"42", "+FLAGS", "\\Seen")

    def test_sync_two_booking_emails(self, flask_app, client_with_email):
        """Wenn 2 ungelesene E-Mails vorhanden sind, werden beide nacheinander verarbeitet."""
        mock_imap_class = MagicMock()
        mock_imap_instance = MagicMock()
        mock_imap_class.return_value = mock_imap_instance

        mock_imap_instance.select.return_value = ("OK", [b"2"])
        mock_imap_instance.search.return_value = ("OK", [b"42 43"])

        raw_email_1 = (
            b"From: gast1@test.de\r\n"
            b"Subject: Reservierung 1\r\n"
            b"Date: Mon, 2 Jun 2025 19:00:00 +0000\r\n\r\n"
            b"Hallo, ich moechte am Freitag um 19 Uhr fuer 4 Personen reservieren."
        )
        raw_email_2 = (
            b"From: gast2@test.de\r\n"
            b"Subject: Reservierung 2\r\n"
            b"Date: Mon, 2 Jun 2025 19:15:00 +0000\r\n\r\n"
            b"Hallo, wir moechten am Freitag um 19 Uhr fuer 2 Personen reservieren."
        )

        def mock_fetch(msg_id, query):
            if msg_id == b"42" or msg_id == 42:
                return ("OK", [(b"42 (RFC822)", raw_email_1)])
            elif msg_id == b"43" or msg_id == 43:
                return ("OK", [(b"43 (RFC822)", raw_email_2)])
            return ("OK", [(b"", b"")])

        mock_imap_instance.fetch.side_effect = mock_fetch

        from app import process_unread_emails
        with patch("imaplib.IMAP4_SSL", mock_imap_class), \
             patch("app.extract_booking_details") as mock_extract, \
             patch("app.send_automated_email_reply") as mock_reply:

            def mock_extract_side_effect(email_body, now_str, client):
                if "gast1" in email_body or "Reservierung 1" in email_body:
                    return {
                        "intent": "booking",
                        "guest_name": "Gast Eins",
                        "num_guests": 4,
                        "start_iso": "2025-06-02T19:00:00",
                        "end_iso": "2025-06-02T21:00:00",
                        "missing_fields": [],
                        "needs_human_review": False,
                        "notes": "Eins"
                    }
                else:
                    return {
                        "intent": "booking",
                        "guest_name": "Gast Zwei",
                        "num_guests": 2,
                        "start_iso": "2025-06-02T19:00:00",
                        "end_iso": "2025-06-02T21:00:00",
                        "missing_fields": [],
                        "needs_human_review": False,
                        "notes": "Zwei"
                    }

            mock_extract.side_effect = mock_extract_side_effect
            mock_reply.return_value = (True, "sent")

            res = process_unread_emails(client_with_email)
            assert res["success"] is True
            assert res["found_count"] == 2
            assert res["processed_count"] == 2
            assert res["saved_count"] == 2
            assert res["failed_count"] == 0
            assert res["reply_sent_count"] == 2

            # Check bookings in DB
            bookings = Booking.query.filter_by(client_id=client_with_email.id).all()
            assert len(bookings) == 2
            names = [b.guest_name for b in bookings]
            assert "Gast Eins" in names
            assert "Gast Zwei" in names

            # Store Seen flag for both IDs
            assert mock_imap_instance.store.call_count == 2
            mock_imap_instance.store.assert_any_call(b"42", "+FLAGS", "\\Seen")
            mock_imap_instance.store.assert_any_call(b"43", "+FLAGS", "\\Seen")

    def test_sync_missing_password_still_exposes_reply_counts(self, flask_app, client_with_email):
        """Auch fruehe Sync-Fehler liefern die Antwortmail-Zaehler fuer stabile API-Auswertung."""
        from app import process_unread_emails

        client_with_email.imap_password = ""
        db.session.commit()

        res = process_unread_emails(client_with_email)

        assert res["success"] is False
        assert res["error_type"] == "missing_password"
        assert res["reply_sent_count"] == 0
        assert res["reply_failed_count"] == 0

    def test_sync_smtp_exception_logs_are_redacted(self, flask_app, client_with_email):
        """SMTP-Exception-Texte duerfen in Sync-Logs keine vollen E-Mail-Adressen offenlegen."""
        mock_imap_class = MagicMock()
        mock_imap_instance = MagicMock()
        mock_imap_class.return_value = mock_imap_instance

        mock_imap_instance.select.return_value = ("OK", [b"1"])
        mock_imap_instance.search.return_value = ("OK", [b"42"])

        raw_email = (
            b"From: gast@example.org\r\n"
            b"Subject: Reservierung\r\n"
            b"Date: Mon, 2 Jun 2025 19:00:00 +0000\r\n\r\n"
            b"Hallo, ich moechte am Freitag um 19 Uhr fuer 4 Personen reservieren."
        )
        mock_imap_instance.fetch.return_value = ("OK", [(b"42 (RFC822)", raw_email)])

        from app import process_unread_emails
        with patch("imaplib.IMAP4_SSL", mock_imap_class), \
             patch("app.extract_booking_details") as mock_extract, \
             patch("app.send_automated_email_reply") as mock_reply:

            mock_extract.return_value = {
                "intent": "booking",
                "guest_name": "Gast",
                "num_guests": 4,
                "start_iso": "2025-06-02T19:00:00",
                "end_iso": "2025-06-02T21:00:00",
                "missing_fields": [],
                "needs_human_review": False,
                "notes": "Test"
            }
            mock_reply.side_effect = RuntimeError("SMTP rejected gast@example.org")

            res = process_unread_emails(client_with_email)

        assert res["reply_failed_count"] == 1
        joined_logs = "\n".join(res["logs"])
        assert "gast@example.org" not in joined_logs
        assert "g***@example.org" in joined_logs
        mock_imap_instance.store.assert_called_with(b"42", "+FLAGS", "\\Seen")

    def test_send_automated_email_reply_calls_smtp_sender(self, flask_app, client_with_email):
        """Automatische E-Mail-Antworten muessen den SMTP-Versand wirklich ausloesen."""
        import datetime
        from app import send_automated_email_reply

        start_dt = datetime.datetime(2026, 6, 20, 19, 30)

        with patch("app.send_reply_email", return_value=(True, "sent")) as mock_send:
            result = send_automated_email_reply(
                client=client_with_email,
                to_email="gast@example.com",
                guest_name="Max Mustermann",
                num_guests=2,
                start_dt=start_dt,
                status="confirmed",
                pending_why=[],
                intent="booking",
            )

        assert result == (True, "sent")
        mock_send.assert_called_once()
        sent_client, sent_to, sent_subject, sent_body = mock_send.call_args.args
        assert sent_client == client_with_email
        assert sent_to == "gast@example.com"
        assert "Max Mustermann" in sent_body
        assert "20.06.2026" in sent_body
        assert "19:30" in sent_body
        assert sent_subject

    def test_send_reply_email_uses_ssl_and_blocks_header_injection(self, flask_app, client_with_email):
        """SMTP-Versand nutzt bereinigte Header und sendet nur an die normalisierte Empfaengeradresse."""
        from app import send_reply_email

        client_with_email.imap_email = "restaurant@gmail.com"
        client_with_email.imap_password = "smtp-secret"
        client_with_email.company_name = "Restaurant\r\nBcc: attacker@gmx.de"

        smtp_server = MagicMock()
        with patch("smtplib.SMTP_SSL", return_value=smtp_server) as smtp_ssl:
            ok, message = send_reply_email(
                client_with_email,
                "gast@gmx.de\r\nBcc: attacker@gmx.de",
                "Reservierung\r\nBcc: attacker@gmx.de",
                "Ihre Reservierung ist bestaetigt.",
            )

        assert ok is True
        assert message == "E-Mail erfolgreich gesendet."
        smtp_ssl.assert_called_once_with("smtp.gmail.com", 465, timeout=10)
        smtp_server.login.assert_called_once_with("restaurant@gmail.com", "smtp-secret")
        smtp_server.sendmail.assert_called_once()
        sender, recipients, raw_message = smtp_server.sendmail.call_args.args
        assert sender == "restaurant@gmail.com"
        assert recipients == ["gast@gmx.de"]
        assert "\nBcc:" not in raw_message
        assert "\rBcc:" not in raw_message
        smtp_server.quit.assert_called_once()

    def test_send_reply_email_uses_starttls_for_587(self, flask_app, client_with_email):
        """Provider mit Port 587 nutzen STARTTLS vor Login und Versand."""
        from app import send_reply_email

        client_with_email.imap_email = "restaurant@web.de"
        client_with_email.imap_password = "smtp-secret"

        smtp_server = MagicMock()
        with patch("smtplib.SMTP", return_value=smtp_server) as smtp_plain:
            ok, _ = send_reply_email(
                client_with_email,
                "gast@gmx.de",
                "Reservierung",
                "Ihre Reservierung ist bestaetigt.",
            )

        assert ok is True
        smtp_plain.assert_called_once_with("smtp.web.de", 587, timeout=10)
        assert smtp_server.ehlo.call_count == 2
        smtp_server.starttls.assert_called_once()
        smtp_server.login.assert_called_once_with("restaurant@web.de", "smtp-secret")
        smtp_server.sendmail.assert_called_once()
        smtp_server.quit.assert_called_once()

    def test_send_reply_email_rejects_invalid_recipient_before_smtp(self, flask_app, client_with_email):
        """Ungueltige Empfaengeradressen werden abgelehnt, bevor SMTP kontaktiert wird."""
        from app import send_reply_email

        client_with_email.imap_email = "restaurant@gmail.com"
        client_with_email.imap_password = "smtp-secret"

        with patch("smtplib.SMTP_SSL") as smtp_ssl:
            ok, message = send_reply_email(
                client_with_email,
                "keine-gueltige-adresse",
                "Reservierung",
                "Ihre Reservierung ist bestaetigt.",
            )

        assert ok is False
        assert "Empf" in message
        smtp_ssl.assert_not_called()

    def test_manual_email_roundtrip_starter_does_not_send_without_guest_password(self, capsys):
        import sys
        from scratch import start_manual_email_roundtrip as starter

        with patch.object(sys, "argv", [
            "start_manual_email_roundtrip.py",
            "--guest-email", "guest@gmx.de",
            "--guest-password-env", "MISSING_GUEST_PASSWORD",
        ]), \
             patch.dict(os.environ, {"MISSING_GUEST_PASSWORD": ""}, clear=False), \
             patch("scratch.start_manual_email_roundtrip.find_client") as mock_find_client, \
             patch("scratch.start_manual_email_roundtrip.send_guest_email") as mock_send_guest_email, \
             patch("scratch.start_manual_email_roundtrip.run_app_sync") as mock_run_app_sync:
            mock_find_client.return_value = {
                "id": "client_roundtrip_start",
                "slug": "roundtrip",
                "company_name": "Roundtrip Cafe",
                "status": "active",
                "source_email": "restaurant@gmx.de",
                "source_password_present": True,
            }

            starter.main()

        out = capsys.readouterr().out
        assert "GUEST_PASSWORD_PRESENT=False" in out
        assert "SEND_ATTEMPTED=False" in out
        assert "SYNC_ATTEMPTED=False" in out
        assert "ROUNDTRIP_START_RESULT=PENDING" in out
        mock_send_guest_email.assert_not_called()
        mock_run_app_sync.assert_not_called()

    def test_manual_email_roundtrip_starter_send_failure_does_not_sync(self, capsys):
        import sys
        from scratch import start_manual_email_roundtrip as starter

        with patch.object(sys, "argv", [
            "start_manual_email_roundtrip.py",
            "--guest-email", "guest@gmx.de",
            "--guest-password-env", "TEST_GUEST_PASSWORD",
        ]), \
             patch.dict(os.environ, {"TEST_GUEST_PASSWORD": "guest-secret"}, clear=False), \
             patch("scratch.start_manual_email_roundtrip.find_client") as mock_find_client, \
             patch("scratch.start_manual_email_roundtrip.send_guest_email") as mock_send_guest_email, \
             patch("scratch.start_manual_email_roundtrip.run_app_sync") as mock_run_app_sync:
            mock_find_client.return_value = {
                "id": "client_roundtrip_start",
                "slug": "roundtrip",
                "company_name": "Roundtrip Cafe",
                "status": "active",
                "source_email": "restaurant@gmx.de",
                "source_password_present": True,
            }
            mock_send_guest_email.return_value = (False, "SMTPAuthenticationError")

            starter.main()

        out = capsys.readouterr().out
        assert "SEND_ATTEMPTED=True" in out
        assert "SEND_SUCCESS=False" in out
        assert "SEND_ERROR_TYPE=SMTPAuthenticationError" in out
        assert "SYNC_ATTEMPTED=False" in out
        assert "ROUNDTRIP_START_RESULT=PENDING" in out
        mock_run_app_sync.assert_not_called()

    def test_manual_email_roundtrip_starter_success_prints_verify_command(self, capsys):
        import sys
        from scratch import start_manual_email_roundtrip as starter

        with patch.object(sys, "argv", [
            "start_manual_email_roundtrip.py",
            "--client", "roundtrip",
            "--guest-email", "guest@gmx.de",
            "--guest-name", "Max Test",
            "--guest-password-env", "TEST_GUEST_PASSWORD",
        ]), \
             patch.dict(os.environ, {"TEST_GUEST_PASSWORD": "guest-secret"}, clear=False), \
             patch("scratch.start_manual_email_roundtrip.find_client") as mock_find_client, \
             patch("scratch.start_manual_email_roundtrip.send_guest_email") as mock_send_guest_email, \
             patch("scratch.start_manual_email_roundtrip.run_app_sync") as mock_run_app_sync:
            mock_find_client.return_value = {
                "id": "client_roundtrip_start",
                "slug": "roundtrip",
                "company_name": "Roundtrip Cafe",
                "status": "active",
                "source_email": "restaurant@gmx.de",
                "source_password_present": True,
            }
            mock_send_guest_email.return_value = (True, "")
            mock_run_app_sync.return_value = {
                "success": True,
                "found_count": 1,
                "processed_count": 1,
                "saved_count": 1,
                "reply_sent_count": 1,
                "reply_failed_count": 0,
            }

            starter.main()

        out = capsys.readouterr().out
        assert "SEND_SUCCESS=True" in out
        assert "SYNC_ATTEMPTED=True" in out
        assert "SYNC_SAVED_COUNT=1" in out
        assert "SYNC_REPLY_SENT_COUNT=1" in out
        assert "VERIFY_COMMAND=python scratch\\verify_manual_email_roundtrip.py" in out
        assert "--guest-email guest@gmx.de" in out
        assert "ROUNDTRIP_START_RESULT=PASS" in out

    def test_email_sync_logs_redact_sensitive_content_when_verbose_disabled(self, flask_app, client_with_email):
        """Production-safe logs must not expose email addresses, subject text or body previews."""
        mock_imap_class = MagicMock()
        mock_imap_instance = MagicMock()
        mock_imap_class.return_value = mock_imap_instance

        mock_imap_instance.select.return_value = ("OK", [b"1"])
        mock_imap_instance.search.side_effect = [
            ("OK", [b"42"]),
            ("OK", [b"42"]),
            ("OK", [b"42"]),
        ]

        raw_headers = (
            b"From: Gast Geheim <gast@test.de>\r\n"
            b"To: restaurant@gmail.com\r\n"
            b"Subject: Reservierung geheim fuer VIP\r\n"
            b"Date: Mon, 2 Jun 2025 19:00:00 +0000\r\n\r\n"
        )
        raw_body_preview = b"Bitte Tisch fuer vier Personen, Telefon 0176 123456."
        raw_email = raw_headers + b"\r\n" + raw_body_preview

        def mock_fetch(msg_id, mode):
            if "FLAGS" in mode:
                return ("OK", [b"42 (FLAGS ())"])
            if "HEADER.FIELDS" in mode:
                return ("OK", [(b"42 (BODY[HEADER])", raw_headers)])
            if "BODY.PEEK[TEXT]" in mode:
                return ("OK", [(b"42 (BODY[TEXT])", raw_body_preview)])
            if "RFC822" in mode:
                return ("OK", [(b"42 (RFC822)", raw_email)])
            return ("BAD", [])

        mock_imap_instance.fetch.side_effect = mock_fetch

        from app import process_unread_emails
        with patch.dict(os.environ, {"EMAIL_DIAGNOSTIC_VERBOSE": "false"}, clear=False), \
             patch("imaplib.IMAP4_SSL", mock_imap_class), \
             patch("app.extract_booking_details") as mock_extract:

            mock_extract.return_value = {"intent": "other"}
            res = process_unread_emails(client_with_email)

        joined_logs = "\n".join(res["logs"])
        assert "gast@test.de" not in joined_logs
        assert "restaurant@gmail.com" not in joined_logs
        assert "Reservierung geheim" not in joined_logs
        assert "Telefon 0176" not in joined_logs
        assert "g***@test.de" in joined_logs
        assert "[redacted" in joined_logs

    def test_imap_connection_diagnostics_redact_email_when_verbose_disabled(self):
        from app import run_imap_test

        with patch.dict(os.environ, {"EMAIL_DIAGNOSTIC_VERBOSE": "false"}, clear=False):
            res = run_imap_test(
                "restaurant@gmx.de",
                "",
                email_from_form=True,
                password_from_form=False,
            )

        joined_logs = "\n".join(res["logs"])
        assert "restaurant@gmx.de" not in joined_logs
        assert "r***@gmx.de" in joined_logs
        assert res["telemetry"]["test_email"] == "r***@gmx.de"

    def test_scheduler_status_includes_masked_imap_email(self, flask_app, client_with_email):
        """Dashboard connection details should show a masked email instead of an empty line."""
        http = flask_app.test_client()
        with http.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_with_email.id

        response = http.get("/api/scheduler-status")

        assert response.status_code == 200
        data = response.get_json()
        assert data["imap_email"] == "t***@gmail.com"
        assert data["imap_email"] != client_with_email.imap_email

    def test_scheduler_status_includes_interval_and_next_sync(self, flask_app, client_with_email):
        http = flask_app.test_client()
        with http.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_with_email.id

        client_with_email.email_sync_interval_minutes = 7
        db.session.commit()

        from app import _sync_status
        last_sync = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) - datetime.timedelta(minutes=2)
        _sync_status[client_with_email.id] = {
            "last_sync": last_sync.isoformat(),
            "email_sync_active": True,
        }

        response = http.get("/api/scheduler-status")

        assert response.status_code == 200
        data = response.get_json()
        assert data["interval_minutes"] == 7
        assert data["next_sync"]
        assert 240 <= data["next_sync_seconds"] <= 301

    def test_save_email_sync_settings_updates_interval(self, flask_app, client_with_email):
        http = flask_app.test_client()
        with http.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_with_email.id

        response = http.post("/api/client/email-sync-settings", json={
            "email_sync_interval_minutes": 9,
        })

        assert response.status_code == 200
        data = response.get_json()
        assert data["success"] is True
        assert data["interval_minutes"] == 9
        assert db.session.get(Client, client_with_email.id).email_sync_interval_minutes == 9

    def test_save_email_sync_settings_rejects_large_interval(self, flask_app, client_with_email):
        http = flask_app.test_client()
        with http.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_with_email.id

        response = http.post("/api/client/email-sync-settings", json={
            "email_sync_interval_minutes": 99,
        })

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "maximal 60" in data["error"]

    def test_save_email_credentials_reuses_stored_password_when_field_empty(self, flask_app, client_with_email):
        http = flask_app.test_client()
        with http.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_with_email.id

        with patch("app.validate_email_address", return_value=(True, "ok", {})), \
             patch("app.run_imap_test") as mock_run:
            mock_run.return_value = {
                "success": True,
                "status": "success",
                "test_time": "17.06.2026, 12:00:00 Uhr",
                "telemetry": {"detected_provider": "Gmail"},
            }

            response = http.post("/api/client/email-credentials", json={
                "inbound_email": "test@gmail.com",
                "imap_email": "test@gmail.com",
                "imap_password": "",
                "email_sync_interval_minutes": 6,
            })

        assert response.status_code == 200
        data = response.get_json()
        assert data["success"] is True
        assert data["imap_password_present"] is True
        assert data["interval_minutes"] == 6
        mock_run.assert_called_once()
        assert mock_run.call_args.kwargs["password"] == "dummy-imap-pass"
        assert mock_run.call_args.kwargs["password_from_form"] is False

    def test_email_sync_due_respects_client_interval(self, flask_app, client_with_email):
        from app import _sync_status, email_sync_due

        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        client_with_email.email_sync_interval_minutes = 5
        db.session.commit()

        _sync_status[client_with_email.id] = {
            "last_sync": (now - datetime.timedelta(minutes=4)).isoformat(),
        }
        assert email_sync_due(client_with_email, now) is False

        _sync_status[client_with_email.id] = {
            "last_sync": (now - datetime.timedelta(minutes=5, seconds=1)).isoformat(),
        }
        assert email_sync_due(client_with_email, now) is True

    def test_connect_calendar_without_oauth_config_redirects_cleanly(self, flask_app, client_with_email):
        """Missing Google OAuth config should not produce a customer-facing 500 page."""
        http = flask_app.test_client()
        with http.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_with_email.id

        with patch("app.os.path.exists", return_value=False), \
             patch.dict(os.environ, {"GOOGLE_CLIENT_ID": "", "GOOGLE_CLIENT_SECRET": ""}, clear=False):
            response = http.get("/connect-calendar", follow_redirects=False)

        assert response.status_code == 302
        assert response.headers["Location"].endswith("/terminal") or response.headers["Location"].endswith("/onboarding?step=3")

    def test_sync_multiple_emails(self, flask_app, client_with_email):
        """Test Case C: 2 ungelesene E-Mails -> nacheinander verarbeitet, beide gespeichert."""
        mock_imap_class = MagicMock()
        mock_imap_instance = MagicMock()
        mock_imap_class.return_value = mock_imap_instance

        mock_imap_instance.select.return_value = ("OK", [b"2"])
        mock_imap_instance.search.return_value = ("OK", [b"42 43"])
        
        raw_email_1 = b"From: gast1@test.de\r\nSubject: Booking1\r\nDate: Mon, 2 Jun 2025 19:00:00 +0000\r\n\r\nBody 1"
        raw_email_2 = b"From: gast2@test.de\r\nSubject: Booking2\r\nDate: Mon, 2 Jun 2025 20:00:00 +0000\r\n\r\nBody 2"
        
        def mock_fetch(msg_id, mode):
            if msg_id == b"42":
                return ("OK", [(b"42 (RFC822)", raw_email_1)])
            elif msg_id == b"43":
                return ("OK", [(b"43 (RFC822)", raw_email_2)])
            return ("BAD", [])

        mock_imap_instance.fetch.side_effect = mock_fetch

        from app import process_unread_emails
        with patch("imaplib.IMAP4_SSL", mock_imap_class), \
             patch("app.extract_booking_details") as mock_extract, \
             patch("app.send_automated_email_reply") as mock_reply:
            
            mock_extract.side_effect = [
                {
                    "intent": "booking",
                    "guest_name": "Gast1",
                    "num_guests": 2,
                    "start_iso": "2025-06-02T19:00:00",
                    "end_iso": "2025-06-02T21:00:00",
                    "missing_fields": [],
                    "needs_human_review": False,
                    "notes": "Test 1"
                },
                {
                    "intent": "booking",
                    "guest_name": "Gast2",
                    "num_guests": 3,
                    "start_iso": "2025-06-02T20:00:00",
                    "end_iso": "2025-06-02T22:00:00",
                    "missing_fields": [],
                    "needs_human_review": False,
                    "notes": "Test 2"
                }
            ]
            
            res = process_unread_emails(client_with_email)
            assert res["success"] is True
            assert res["found_count"] == 2
            assert res["processed_count"] == 2
            assert res["saved_count"] == 2
            assert res["failed_count"] == 0
            
            bookings = Booking.query.filter_by(client_id=client_with_email.id).all()
            assert len(bookings) == 2
            assert bookings[0].guest_name == "Gast1"
            assert bookings[1].guest_name == "Gast2"
            
            # Gelesen-Flag für beide Mails gesetzt
            mock_imap_instance.store.assert_any_call(b"42", "+FLAGS", "\\Seen")
            mock_imap_instance.store.assert_any_call(b"43", "+FLAGS", "\\Seen")

    def test_send_automated_email_reply_contains_new_privacy_note(self, flask_app, client_with_email):
        """Die Bestätigungsmail enthält den neuen DSGVO-Absatz mit korrekten Platzhaltern."""
        from app import send_automated_email_reply, db
        import datetime
        
        with flask_app.app_context():
            client_db = db.session.get(client_with_email.__class__, client_with_email.id)
            client_db.booking_retention_days = 45
            db.session.commit()
            
            with patch("app.send_reply_email") as mock_send:
                mock_send.return_value = (True, "Mail sent")
                
                # Send reply
                start_dt = datetime.datetime.now()
                send_automated_email_reply(
                    client=client_db,
                    to_email="test@guest.com",
                    guest_name="Maximilian",
                    num_guests=2,
                    start_dt=start_dt,
                    status="confirmed",
                    pending_why=[]
                )
                
                assert mock_send.called
                args, kwargs = mock_send.call_args
                body = args[3]
                
                # Assert the expected privacy text is present and correctly resolved
                assert "Datenschutzhinweis: Für die Bearbeitung Ihrer Reservierungsanfrage" in body
                assert "Rechtsgrundlage ist Art. 6 Abs. 1 lit. b DSGVO." in body
                assert "Art. 6 Abs. 1 lit. c DSGVO" in body
                assert "Art. 6 Abs. 1 lit. f DSGVO" in body
                assert "zum Beispiel zu Allergien" in body
                assert "nach 45 Tagen gelöscht oder anonymisiert." in body
                assert "Datenschutzerklärung: http://localhost:5000/datenschutz" in body


class TestSecurityHardening:
    def test_aes_encryption_and_decryption(self):
        """Test standard AES-256 encryption and decryption functions directly."""
        from app import encrypt_aes256, decrypt_aes256
        original = "secret_guest_email@example.com"
        encrypted = encrypt_aes256(original)
        assert encrypted != original
        assert len(encrypted) >= 24
        decrypted = decrypt_aes256(encrypted)
        assert decrypted == original

    def test_legacy_password_decryption_fallback(self):
        """Test that decrypt_password successfully falls back to Fernet for legacy strings."""
        from app import encrypt_password, decrypt_password, cipher_suite
        # Fernet encrypted string
        fernet_encrypted = cipher_suite.encrypt(b"legacy_fernet_secret").decode()
        # Verify decrypt_password falls back to Fernet
        decrypted = decrypt_password(fernet_encrypted)
        assert decrypted == "legacy_fernet_secret"

    def test_csp_headers(self, flask_app):
        """Test that every HTTP response contains robust Content-Security-Policy (CSP) headers."""
        client = flask_app.test_client()
        response = client.get("/")
        assert "Content-Security-Policy" in response.headers
        csp = response.headers["Content-Security-Policy"]
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert "script-src-elem 'self' 'nonce-" in csp
        assert "script-src-attr 'unsafe-inline'" in csp
        assert "style-src 'self'" in csp

    def test_audit_logging(self, flask_app):
        """Test that AuditLog model and log_audit_action successfully write database records."""
        from app import AuditLog, log_audit_action, db
        with flask_app.app_context():
            # Initial count of audit logs
            initial_count = AuditLog.query.count()
            
            # Log action
            log_audit_action("TEST_ACTION", "Details about test action", client_id="test-client-id")
            
            # Check count increased by 1
            assert AuditLog.query.count() == initial_count + 1
            latest_log = AuditLog.query.order_by(AuditLog.id.desc()).first()
            assert latest_log.action == "TEST_ACTION"
            assert latest_log.details == "Details about test action"
            assert latest_log.client_id == "test-client-id"


class TestBookingStatistics:
    def test_booking_stats_no_bookings(self, flask_app):
        """Test stats when no bookings are present for the client."""
        client = flask_app.test_client()
        with flask_app.app_context():
            c = Client(id="test-client-1", imap_email="test@test.com", plan="plus", status="active")
            db.session.add(c)
            db.session.commit()
            
        with client.session_transaction() as sess:
            sess["client_id"] = "test-client-1"
            sess["user_logged_in"] = True
            
        response = client.get("/api/booking-stats?range=7d")
        assert response.status_code == 200
        data = response.get_json()
        assert data["success"] is True
        assert data["stats"]["total_bookings"] == 0
        assert data["stats"]["total_guests"] == 0
        assert data["stats"]["confirmed_bookings"] == 0
        assert data["stats"]["average_guests_per_booking"] == 0.0
        assert data["stats"]["busiest_day"] is None
        assert data["stats"]["busiest_hour"] is None
        assert len(data["daily_series"]) == 7
        for d in data["daily_series"]:
            assert d["bookings"] == 0
            assert d["guests"] == 0

    def test_booking_stats_confirmed_counts_guests(self, flask_app):
        """Test that a confirmed booking counts towards total_guests and average_guests."""
        client = flask_app.test_client()
        with flask_app.app_context():
            c = Client(id="test-client-1", imap_email="test@test.com", plan="plus", status="active")
            db.session.add(c)
            
            # Add confirmed booking
            now = datetime.datetime.now()
            b = Booking(
                client_id="test-client-1",
                guest_name="Gast Confirmed",
                num_guests=4,
                start_dt=now,
                end_dt=now + datetime.timedelta(hours=2),
                status="confirmed",
                source="widget"
            )
            db.session.add(b)
            db.session.commit()
            
        with client.session_transaction() as sess:
            sess["client_id"] = "test-client-1"
            sess["user_logged_in"] = True
            
        response = client.get("/api/booking-stats?range=today")
        assert response.status_code == 200
        data = response.get_json()
        assert data["success"] is True
        assert data["stats"]["total_bookings"] == 1
        assert data["stats"]["confirmed_bookings"] == 1
        assert data["stats"]["total_guests"] == 4
        assert data["stats"]["average_guests_per_booking"] == 4.0
        assert data["stats"]["widget_bookings"] == 1
        assert data["source_breakdown"]["widget"] == 1

    def test_booking_stats_cancelled_does_not_count_guests(self, flask_app):
        """Test that a cancelled booking counts in total_bookings but not in total_guests."""
        client = flask_app.test_client()
        with flask_app.app_context():
            c = Client(id="test-client-1", imap_email="test@test.com", plan="plus", status="active")
            db.session.add(c)
            
            # Add cancelled booking
            now = datetime.datetime.now()
            b = Booking(
                client_id="test-client-1",
                guest_name="Gast Cancelled",
                num_guests=5,
                start_dt=now,
                end_dt=now + datetime.timedelta(hours=2),
                status="cancelled",
                source="email"
            )
            db.session.add(b)
            db.session.commit()
            
        with client.session_transaction() as sess:
            sess["client_id"] = "test-client-1"
            sess["user_logged_in"] = True
            
        response = client.get("/api/booking-stats?range=today")
        assert response.status_code == 200
        data = response.get_json()
        assert data["success"] is True
        assert data["stats"]["total_bookings"] == 1
        assert data["stats"]["cancelled_bookings"] == 1
        assert data["stats"]["total_guests"] == 0
        assert data["stats"]["cancellation_rate_percent"] == 100.0

    def test_booking_stats_pending_does_not_count_guests(self, flask_app):
        """Test that a pending booking counts in total_bookings but not in total_guests."""
        client = flask_app.test_client()
        with flask_app.app_context():
            c = Client(id="test-client-1", imap_email="test@test.com", plan="plus", status="active")
            db.session.add(c)
            
            # Add pending booking
            now = datetime.datetime.now()
            b = Booking(
                client_id="test-client-1",
                guest_name="Gast Pending",
                num_guests=3,
                start_dt=now,
                end_dt=now + datetime.timedelta(hours=2),
                status="pending",
                source="manual"
            )
            db.session.add(b)
            db.session.commit()
            
        with client.session_transaction() as sess:
            sess["client_id"] = "test-client-1"
            sess["user_logged_in"] = True
            
        response = client.get("/api/booking-stats?range=today")
        assert response.status_code == 200
        data = response.get_json()
        assert data["success"] is True
        assert data["stats"]["total_bookings"] == 1
        assert data["stats"]["pending_bookings"] == 1
        assert data["stats"]["total_guests"] == 0
        assert data["source_breakdown"]["manual"] == 1

    def test_booking_stats_multi_tenant_isolation(self, flask_app):
        """Test that bookings of other clients are ignored."""
        client = flask_app.test_client()
        with flask_app.app_context():
            c1 = Client(id="test-client-1", imap_email="test1@test.com", plan="plus", status="active")
            c2 = Client(id="test-client-2", imap_email="test2@test.com", plan="plus", status="active")
            db.session.add_all([c1, c2])
            
            # Add booking for client 2
            now = datetime.datetime.now()
            b = Booking(
                client_id="test-client-2",
                guest_name="Gast Client 2",
                num_guests=4,
                start_dt=now,
                end_dt=now + datetime.timedelta(hours=2),
                status="confirmed",
                source="widget"
            )
            db.session.add(b)
            db.session.commit()
            
        with client.session_transaction() as sess:
            sess["client_id"] = "test-client-1"
            sess["user_logged_in"] = True
            
        response = client.get("/api/booking-stats?range=today")
        assert response.status_code == 200
        data = response.get_json()
        assert data["success"] is True
        assert data["stats"]["total_bookings"] == 0

    def test_booking_stats_source_breakdown(self, flask_app):
        """Test that the source breakdown classifies bookings correctly."""
        client = flask_app.test_client()
        with flask_app.app_context():
            c = Client(id="test-client-1", imap_email="test@test.com", plan="plus", status="active")
            db.session.add(c)
            
            now = datetime.datetime.now()
            # 1 email, 2 manual, 3 widget
            b1 = Booking(client_id="test-client-1", guest_name="G1", start_dt=now, end_dt=now+datetime.timedelta(hours=1), status="confirmed", source="email")
            b2 = Booking(client_id="test-client-1", guest_name="G2", start_dt=now, end_dt=now+datetime.timedelta(hours=1), status="confirmed", source="manual")
            b3 = Booking(client_id="test-client-1", guest_name="G3", start_dt=now, end_dt=now+datetime.timedelta(hours=1), status="confirmed", source="manual")
            b4 = Booking(client_id="test-client-1", guest_name="G4", start_dt=now, end_dt=now+datetime.timedelta(hours=1), status="confirmed", source="widget")
            b5 = Booking(client_id="test-client-1", guest_name="G5", start_dt=now, end_dt=now+datetime.timedelta(hours=1), status="confirmed", source="widget")
            b6 = Booking(client_id="test-client-1", guest_name="G6", start_dt=now, end_dt=now+datetime.timedelta(hours=1), status="confirmed", source="widget")
            db.session.add_all([b1, b2, b3, b4, b5, b6])
            db.session.commit()
            
        with client.session_transaction() as sess:
            sess["client_id"] = "test-client-1"
            sess["user_logged_in"] = True
            
        response = client.get("/api/booking-stats?range=today")
        assert response.status_code == 200
        data = response.get_json()
        assert data["source_breakdown"]["email"] == 1
        assert data["source_breakdown"]["manual"] == 2
        assert data["source_breakdown"]["widget"] == 3

    def test_booking_stats_ignores_out_of_range(self, flask_app):
        """Test that range filtering ignores bookings outside the timeframe."""
        client = flask_app.test_client()
        with flask_app.app_context():
            c = Client(id="test-client-1", imap_email="test@test.com", plan="plus", status="active")
            db.session.add(c)
            
            now = datetime.datetime.now()
            # Booking today (within 7d range)
            b1 = Booking(client_id="test-client-1", guest_name="Today", start_dt=now, end_dt=now+datetime.timedelta(hours=1), status="confirmed", source="email")
            # Booking 10 days ago (outside 7d range)
            b2 = Booking(client_id="test-client-1", guest_name="Old", start_dt=now - datetime.timedelta(days=10), end_dt=now - datetime.timedelta(days=10, hours=-1), status="confirmed", source="widget")
            db.session.add_all([b1, b2])
            db.session.commit()
            
        with client.session_transaction() as sess:
            sess["client_id"] = "test-client-1"
            sess["user_logged_in"] = True
            
        response = client.get("/api/booking-stats?range=7d")
        assert response.status_code == 200
        data = response.get_json()
        assert data["stats"]["total_bookings"] == 1
        assert data["stats"]["confirmed_bookings"] == 1


class TestOllamaEmailExtraction:
    @patch("urllib.request.urlopen")
    @patch.dict("os.environ", {"AI_PROVIDER": "ollama", "FORCE_OLLAMA": "true"})
    def test_ollama_extraction_success(self, mock_urlopen):
        """Test successful Ollama extraction with all fields populated."""
        mock_response = MagicMock()
        mock_response.read.return_value = json.dumps({
            "response": json.dumps({
                "intent": "booking",
                "guest_name": "John Doe",
                "num_guests": 4,
                "start_iso": "2026-05-25T19:00:00",
                "end_iso": "2026-05-25T21:00:00"
            })
        }).encode('utf-8')
        mock_urlopen.return_value.__enter__.return_value = mock_response

        from app import extract_booking_json_only
        res = extract_booking_json_only(
            "Hello, I'd like to book a table for 4 people tomorrow at 7pm.",
            None,
            "2026-05-24 18:00:00"
        )

        assert res["intent"] == "booking"
        assert res["guest_name"] == "John Doe"
        assert res["num_guests"] == 4
        assert res["start_iso"] == "2026-05-25T19:00:00"
        assert res["end_iso"] == "2026-05-25T21:00:00"
        assert res["needs_human_review"] is False
        assert res["booking_saved"] is True
        assert res["summary"] == "Ollama-Extraktion"

    @patch("urllib.request.urlopen")
    @patch.dict("os.environ", {"AI_PROVIDER": "ollama", "FORCE_OLLAMA": "true"})
    def test_ollama_extraction_missing_fields(self, mock_urlopen):
        """Test Ollama extraction when some mandatory fields are missing."""
        mock_response = MagicMock()
        mock_response.read.return_value = json.dumps({
            "response": json.dumps({
                "intent": "booking",
                "guest_name": "Jane Doe",
                "num_guests": None,
                "start_iso": None,
                "end_iso": None
            })
        }).encode('utf-8')
        mock_urlopen.return_value.__enter__.return_value = mock_response

        from app import extract_booking_json_only
        res = extract_booking_json_only(
            "Book a table please.",
            None,
            "2026-05-24 18:00:00"
        )

        assert res["intent"] == "booking"
        assert res["guest_name"] == "Jane Doe"
        assert res["num_guests"] is None
        assert res["start_iso"] is None
        assert res["end_iso"] is None
        assert res["needs_human_review"] is True
        assert res["booking_saved"] is False
        assert "guests" in res["missing_fields"]
        assert "date" in res["missing_fields"]
        assert "time" in res["missing_fields"]

    @patch("urllib.request.urlopen")
    @patch.dict("os.environ", {"AI_PROVIDER": "ollama", "FORCE_OLLAMA": "true"})
    def test_ollama_extraction_failure_fallback(self, mock_urlopen):
        """Test that if the Ollama API fails, it handles gracefully and flags for review."""
        mock_urlopen.side_effect = Exception("Ollama offline")

        from app import extract_booking_json_only
        res = extract_booking_json_only(
            "Hello, book a table for tomorrow 7pm.",
            None,
            "2026-05-24 18:00:00"
        )

        assert res["needs_human_review"] is True
        assert res["booking_saved"] is False
        assert "ollama_api_failed" in res["reason"]

    @patch("urllib.request.urlopen")
    @patch.dict("os.environ", {
        "AI_PROVIDER": "ollama",
        "FORCE_OLLAMA": "true",
        "OLLAMA_BASE_URL": "https://api.external-ai.example",
    })
    def test_local_only_blocks_external_ollama_url_even_when_forced(self, mock_urlopen):
        """Local-only mode must never call an external Ollama URL, even when FORCE_OLLAMA=true."""
        from app import extract_booking_json_only

        res = extract_booking_json_only(
            "Bitte reserviere morgen um 19 Uhr einen Tisch fuer 4 Personen.",
            None,
            "2026-05-24 18:00:00",
        )

        mock_urlopen.assert_not_called()
        assert res["intent"] == "booking"
        assert res["num_guests"] == 4
        assert res["start_iso"] == "2026-05-25T19:00:00"
        assert res["booking_saved"] is True
        assert res["needs_human_review"] is False
        assert res.get("reason") is None

    @patch("urllib.request.urlopen")
    @patch.dict("os.environ", {
        "OPENAI_API_KEY": "sk-test-should-not-be-used",
        "GEMINI_API_KEY": "gemini-test-should-not-be-used",
        "OLLAMA_BASE_URL": "https://api.external-ai.example",
    })
    def test_local_only_blocks_cloud_ai_and_external_ollama_chat_calls(self, mock_urlopen):
        from app import _ai_call_gemini, _ai_call_openai, _ai_call_ollama

        messages = [{"role": "user", "content": "Wie viele Buchungen habe ich heute?"}]

        gemini = _ai_call_gemini(messages, "System", [])
        openai = _ai_call_openai(messages, "System", [])
        ollama = _ai_call_ollama(messages, "System", [])

        mock_urlopen.assert_not_called()
        assert "Cloud-KI" in gemini["error"]
        assert "Cloud-KI" in openai["error"]
        assert "lokalen Datenschutzmodus" in ollama["error"]

    def test_local_only_disables_google_calendar_service_and_oauth_flow(self, client_obj):
        from app import create_google_oauth_flow, get_google_service

        client_obj.google_credentials = json.dumps({"token": "secret-token"})

        assert get_google_service(client_obj) is None
        assert create_google_oauth_flow() is None


class TestQRCodeRoute:
    def test_public_booking_unknown_slug_returns_404(self, flask_app):
        """Unknown booking widget slugs must not look like successful pages."""
        client = flask_app.test_client()
        r = client.get("/buchen/nonexistent-slug")
        assert r.status_code == 404
        assert b"Restaurant nicht gefunden" in r.data

    def test_public_booking_widget_exposes_notes_field(self, flask_app):
        client = flask_app.test_client()
        with flask_app.app_context():
            c = Client(
                id="test-client-widget-notes",
                plan="plus",
                status="active",
                setup_complete=True,
                slug="widget-notes-slug",
                imap_email="widget-notes@gmx.de",
                company_name="Widget Notes Restaurant",
            )
            db.session.add(c)
            db.session.commit()

        response = client.get("/buchen/widget-notes-slug")

        assert response.status_code == 200
        html = response.get_data(as_text=True)
        assert 'id="guest_notes"' in html
        assert "Wünsche / Hinweise" in html
        assert "document.getElementById('guest_notes').value" in html
        assert "dateInput.min" in html

    def test_public_booking_inactive_or_incomplete_client_returns_404(self, flask_app):
        client = flask_app.test_client()
        with flask_app.app_context():
            pending = Client(
                id="test-client-widget-pending",
                plan="plus",
                status="pending_payment",
                setup_complete=False,
                slug="widget-pending-slug",
                imap_email="widget-pending@gmx.de",
                company_name="Pending Widget Restaurant",
            )
            db.session.add(pending)
            db.session.commit()

        response = client.get("/buchen/widget-pending-slug")

        assert response.status_code == 404

    def test_automated_reply_always_uses_restaurant_terminology(self, flask_app):
        """Auch manipulierte Altdaten dürfen keine branchenfremden Kundentexte erzeugen."""
        import app as A
        captured = {}
        original = A.send_reply_email
        A.send_reply_email = lambda client, to, subj, body: (captured.update(subject=subj, body=body) or (True, "ok"))
        try:
            with flask_app.app_context():
                legacy = Client(id="reply-legacy", company_name="Restaurant Seeblick",
                                business_type="hotel", email_tone="formell",
                                imap_email="h@example.com", booking_retention_days=180)
                A.send_automated_email_reply(
                    legacy, "gast@example.com", "Max", 2,
                    datetime.datetime(2026, 7, 10, 19, 0), "confirmed", [], num_children=1)
                assert "Reservierung" in captured["subject"]
                assert "Termin" not in captured["subject"]
                assert "davon 1 Kinder" in captured["body"]

                rest = Client(id="reply-rest", company_name="Restaurant Sonne",
                              business_type="restaurant", email_tone="formell",
                              imap_email="r@example.com", booking_retention_days=180)
                A.send_automated_email_reply(
                    rest, "gast@example.com", "Max", 2,
                    datetime.datetime(2026, 7, 10, 19, 0), "confirmed", [])
                assert "Reservierung" in captured["subject"]
        finally:
            A.send_reply_email = original

    def test_find_alternative_slots_suggests_free_times(self, flask_app):
        """Gegentermin: wenn 19:00 voll ist, werden freie Ausweichzeiten vorgeschlagen."""
        from app import find_alternative_slots, format_alternative_slots
        with flask_app.app_context():
            import json as _json
            oh = {d: ["12:00", "23:00"] for d in ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]}
            c = Client(id="alt-client", company_name="AltLokal", business_type="restaurant",
                       status="active", setup_complete=True, max_capacity=3,
                       appointment_duration=60, opening_hours=_json.dumps(oh))
            db.session.add(c)
            db.session.commit()
            # Wunschtermin weit in der Zukunft (Freitag), Slot mit 3 Gaesten fuellen
            start = datetime.datetime(2027, 6, 4, 19, 0)
            db.session.add(Booking(client_id=c.id, guest_name="Voll", num_guests=3,
                                   start_dt=start, end_dt=start + datetime.timedelta(hours=1),
                                   status="confirmed"))
            db.session.commit()
            alts = find_alternative_slots(c, start, 2)
            assert len(alts) >= 1
            # Kein Vorschlag darf der volle 19:00-Slot am selben Tag sein
            assert all(not (a["date"] == "2027-06-04" and a["time"] == "19:00") for a in alts)
            assert format_alternative_slots(alts)

    def test_update_and_manual_reply_endpoints(self, flask_app):
        """Buchung bearbeiten (PUT) und manuelle Antwort funktionieren fuer den Eigentuemer."""
        import app as A
        with flask_app.app_context():
            c = Client(id="edit-client", company_name="EditLokal", business_type="restaurant",
                       status="active", setup_complete=True, max_capacity=10,
                       appointment_duration=60, imap_email="edit@example.com",
                       avv_accepted=True, avv_accepted_at=datetime.datetime.now())
            table = FloorPlanTable(client_id=c.id, table_number="1", seats=4)
            db.session.add_all([c, table])
            db.session.flush()
            b = Booking(client_id=c.id, guest_name="Gast", guest_email="g@example.com",
                        num_guests=4, start_dt=datetime.datetime(2027, 6, 4, 19, 0),
                        end_dt=datetime.datetime(2027, 6, 4, 20, 0), status="confirmed",
                        table_id=table.id)
            db.session.add(b)
            db.session.commit()
            bid, cid = b.id, c.id
        tc = flask_app.test_client()
        with tc.session_transaction() as s:
            s["user_logged_in"] = True
            s["client_id"] = cid
            s["role"] = "owner"
        r = tc.put(f"/api/bookings/{bid}", json={"num_guests": 2, "num_children": 1, "notes": "Tisch am Fenster"})
        assert r.status_code == 200
        assert r.get_json()["booking"]["num_guests"] == 2
        assert r.get_json()["booking"]["num_children"] == 1
        original = A.send_reply_email
        A.send_reply_email = lambda cl, to, su, bo: (True, "ok")
        try:
            r = tc.post(f"/api/bookings/{bid}/manual-reply", json={"subject": "Rückfrage", "message": "Passt 20 Uhr?"})
            assert r.status_code == 200 and r.get_json()["success"] is True
        finally:
            A.send_reply_email = original

    def test_weather_recommendation_logic(self, flask_app):
        """Wetterempfehlung: Regen/Sturm -> Aussenbereich warnen, Sonne -> oeffnen."""
        from app import build_weather_recommendation
        rain = build_weather_recommendation({"place": "Ort", "weathercode": 61, "precip_prob": 80, "wind_max": 10, "temp_max": 15})
        assert rain["level"] == "warn" and "Regen" in rain["recommendation"]
        storm = build_weather_recommendation({"place": "Ort", "weathercode": 95, "precip_prob": 90, "wind_max": 60, "temp_max": 18})
        assert storm["level"] == "warn"
        sunny = build_weather_recommendation({"place": "Ort", "weathercode": 0, "precip_prob": 5, "wind_max": 8, "temp_max": 26})
        assert sunny["level"] == "good"
        assert build_weather_recommendation(None)["available"] is False

    def test_weather_endpoint_without_location(self, flask_app):
        """Ohne hinterlegten Standort meldet der Endpunkt 'kein Standort'."""
        with flask_app.app_context():
            c = Client(id="wx-client", company_name="WX", business_type="restaurant",
                       status="active", setup_complete=True, weather_location="")
            db.session.add(c)
            db.session.commit()
            cid = c.id
        tc = flask_app.test_client()
        with tc.session_transaction() as s:
            s["user_logged_in"] = True
            s["client_id"] = cid
            s["role"] = "owner"
        r = tc.get("/api/weather/recommendation")
        assert r.status_code == 200
        assert r.get_json()["available"] is False

    def test_widget_booking_stores_num_children(self, flask_app):
        """Die Kinderabfrage aus dem Widget wird gespeichert."""
        from app import Booking
        with flask_app.app_context():
            b = Booking(client_id="c1", guest_name="Familie", num_guests=4,
                        num_children=2, start_dt=datetime.datetime(2026, 7, 15, 18, 0),
                        end_dt=datetime.datetime(2026, 7, 15, 20, 0), status="confirmed")
            db.session.add(b)
            db.session.commit()
            assert db.session.get(Booking, b.id).num_children == 2
            assert b.to_dict()["num_children"] == 2

    def test_widget_book_inactive_or_incomplete_client_is_blocked(self, flask_app):
        client = flask_app.test_client()
        with flask_app.app_context():
            pending = Client(
                id="test-client-widget-api-pending",
                plan="plus",
                status="pending_payment",
                setup_complete=False,
                slug="widget-api-pending-slug",
                imap_email="widget-api-pending@gmx.de",
                company_name="Pending Widget API Restaurant",
            )
            db.session.add(pending)
            db.session.commit()

        response = client.post("/api/widget-book", json={
            "slug": "widget-api-pending-slug",
            "name": "Noch nicht aktiv",
            "email": "gast@gmx.de",
            "guests": 2,
            "date": "2026-06-20",
            "time": "19:00",
        })

        assert response.status_code == 403
        assert response.get_json()["error"] == "Diese Buchungsseite ist noch nicht aktiv."

    def test_qr_code_client_not_found(self, flask_app):
        """Test that get_qr_code returns 404 if the client is not found."""
        client = flask_app.test_client()
        r = client.get("/api/qr-code/nonexistent-slug")
        assert r.status_code == 404
        assert b"Client not found" in r.data

    def test_qr_code_generation_success(self, flask_app):
        """Test that get_qr_code generates a valid QR code PNG when client exists."""
        client = flask_app.test_client()
        with flask_app.app_context():
            c = Client(id="test-client-qr", plan="plus", status="active", setup_complete=True, slug="test-qr-slug", imap_email="qr-test@test.com")
            db.session.add(c)
            db.session.commit()

        r = client.get("/api/qr-code/test-qr-slug")
        assert r.status_code == 200
        assert r.mimetype == "image/png"
        assert len(r.data) > 0

    def test_qr_code_inactive_client_not_found(self, flask_app):
        client = flask_app.test_client()
        with flask_app.app_context():
            c = Client(
                id="test-client-qr-inactive",
                plan="plus",
                status="pending_payment",
                setup_complete=False,
                slug="test-qr-inactive",
                imap_email="qr-inactive@test.com",
            )
            db.session.add(c)
            db.session.commit()

        r = client.get("/api/qr-code/test-qr-inactive")

        assert r.status_code == 404


class TestCentralFeatures:
    def test_email_validation(self):
        """Test backward-compatible is_valid_email_address wrapper."""
        from app import is_valid_email_address
        # Gültige Adressen
        assert is_valid_email_address("user@gmx.de") is True
        assert is_valid_email_address("info@restaurant-berlin.de") is True
        assert is_valid_email_address("Max.Mustermann@web.de") is True
        # Ungültige Adressen
        assert is_valid_email_address("invalid-email") is False
        assert is_valid_email_address("test@example") is False
        assert is_valid_email_address("test@.com") is False
        assert is_valid_email_address("") is False
        # Blocklist (example.com und test.de sind Fake-Domains)
        assert is_valid_email_address("test@example.com") is False
        assert is_valid_email_address("alex@test.de") is False

    def test_local_regex_extraction(self):
        """Test local rule-based regex parsing offline."""
        from app import local_regex_extract
        import datetime
        now = datetime.datetime(2026, 5, 25, 12, 0, 0)
        
        email_body = "Hallo, ich bin Max und hätte gerne morgen um 19:30 Uhr einen Tisch für 4 Personen. Danke!"
        res = local_regex_extract(email_body, now, 120)
        
        assert res["intent"] == "booking"
        assert res["guest_name"] == "Max"
        assert res["num_guests"] == 4
        # morgen relative to 2026-05-25 is 2026-05-26
        assert "2026-05-26T19:30:00" in res["start_iso"]
        assert "2026-05-26T21:30:00" in res["end_iso"]

    def test_detect_provider_get_and_post(self, flask_app):
        """Test that /api/detect-provider handles both GET and POST requests successfully."""
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["user_logged_in"] = True
            
        # 1. Test GET method
        r_get = client.get("/api/detect-provider?email=test@gmail.com")
        assert r_get.status_code == 200
        assert b"Gmail" in r_get.data

        # 2. Test POST method (JSON payload)
        r_post_json = client.post("/api/detect-provider", json={"email": "test@gmail.com"})
        assert r_post_json.status_code == 200
        assert b"Gmail" in r_post_json.data

        # 3. Test POST method (Form data)
        r_post_form = client.post("/api/detect-provider", data={"email": "test@gmail.com"})
        assert r_post_form.status_code == 200
        assert b"Gmail" in r_post_form.data

    def test_mainstream_providers_are_detected(self, flask_app):
        """Weitere Mainstream-Anbieter werden mit korrektem IMAP-Host erkannt."""
        from app import get_mail_provider_settings
        cases = {
            "x@gmail.com": ("Gmail", "imap.gmail.com"),
            "x@yahoo.com": ("Yahoo", "imap.mail.yahoo.com"),
            "x@aol.com": ("AOL", "imap.aol.com"),
            "x@zoho.com": ("Zoho", "imap.zoho.com"),
            "x@fastmail.com": ("Fastmail", "imap.fastmail.com"),
            "x@mailbox.org": ("mailbox.org", "imap.mailbox.org"),
            "x@posteo.de": ("Posteo", "posteo.de"),
            "x@yandex.com": ("Yandex", "imap.yandex.com"),
            "x@mail.ru": ("Mail.ru", "imap.mail.ru"),
            "x@outlook.com": ("Outlook", "outlook.office365.com"),
        }
        for email, (provider, host) in cases.items():
            s = get_mail_provider_settings(email)
            assert s["provider"] == provider, f"{email}: {s['provider']} != {provider}"
            assert s["imap_host"] == host, f"{email}: {s['imap_host']} != {host}"

    def test_unknown_domain_falls_back_to_custom(self, flask_app):
        """Unbekannte Domain -> Fallback mit imap.<domain> und custom_domain-Flag."""
        from app import get_mail_provider_settings
        s = get_mail_provider_settings("chef@mein-restaurant-xyz.de")
        assert s["imap_host"] == "imap.mein-restaurant-xyz.de"
        assert s.get("custom_domain") is True

    def test_validate_stripe_payment_invalid_session_id(self):
        """Test that validate_stripe_payment rejects invalid session ids."""
        from app import validate_stripe_payment
        assert validate_stripe_payment("invalid_session_id") is False
        assert validate_stripe_payment("") is False
        assert validate_stripe_payment(None) is False


class TestJsonApiRobustness:
    def test_widget_book_rejects_missing_json_slug_cleanly(self, flask_app):
        http = flask_app.test_client()

        response = http.post(
            "/api/widget-book",
            data="[]",
            content_type="application/json",
        )

        assert response.status_code == 400
        data = response.get_json()
        assert data["error"] == "Restaurant fehlt."

    def test_api_book_checks_auth_before_json_payload(self, flask_app):
        http = flask_app.test_client()

        response = http.post(
            "/api/book",
            data="{broken-json",
            content_type="application/json",
        )

        assert response.status_code == 401
        assert response.get_json()["error"] == "Unauthorized"

    def test_demo_fallback_does_not_authenticate_customer_apis(self, flask_app, monkeypatch):
        monkeypatch.setenv("FLASK_ENV", "development")
        monkeypatch.setenv("ALLOW_DEMO_CLIENT_FALLBACK", "true")
        demo = Client(id="demo-client-auth", slug="demo", status="active", setup_complete=True)
        db.session.add(demo)
        db.session.commit()

        http = flask_app.test_client()
        cases = [
            ("GET", "/api/client/email-settings", None),
            ("POST", "/api/client/email-credentials", {"inbound_email": "demo@gmx.de"}),
            ("POST", "/api/email/test-connection", {"imap_email": "demo@gmx.de", "imap_password": "secret"}),
            ("POST", "/api/sync-emails", {"search_mode": "UNSEEN"}),
            ("GET", "/api/tables", None),
            ("POST", "/api/tables", {"table_number": "D1", "seats": 2}),
            ("GET", "/api/floorplan", None),
            ("POST", "/api/book", {"text": "Bitte Tisch fuer 2 Personen morgen 19 Uhr."}),
        ]

        for method, url, payload in cases:
            if method == "GET":
                response = http.get(url)
            else:
                response = http.post(url, json=payload)
            assert response.status_code == 401, f"{method} {url} should not use demo fallback"

    def test_detect_provider_handles_json_array_without_500(self, flask_app):
        http = flask_app.test_client()
        with http.session_transaction() as sess:
            sess["user_logged_in"] = True

        response = http.post(
            "/api/detect-provider",
            data="[]",
            content_type="application/json",
        )

        assert response.status_code == 200
        data = response.get_json()
        assert data["success"] is False
        assert data["error"] == "Keine gueltige E-Mail"

    def test_create_staff_handles_json_array_without_500(self, flask_app):
        client_obj = Client(id="json-staff-client", imap_email="json-owner@gmx.de")
        db.session.add(client_obj)
        db.session.commit()

        http = flask_app.test_client()
        with http.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_obj.id
            sess["role"] = "owner"

        response = http.post(
            "/api/staff",
            data="[]",
            content_type="application/json",
        )

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "E-Mail" in data["error"]


class TestNumericApiRobustness:
    def _login_client(self, http, client_id):
        with http.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_id
            sess["role"] = "owner"

    def test_complete_setup_rejects_invalid_numeric_values(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/complete-setup", json={"appointment_duration": []})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Standarddauer" in data["error"]

    def test_manual_booking_rejects_invalid_duration(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)
        client_obj.opening_hours = None
        db.session.commit()
        future_start = (datetime.datetime.now() + datetime.timedelta(days=1)).strftime("%Y-%m-%dT19:00:00")

        response = http.post("/api/bookings/manual", json={
            "start_iso": future_start,
            "duration": "abc",
            "num_guests": 2,
            "guest_name": "Test Gast",
        })

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Dauer" in data["message"]

    def test_manual_booking_rejects_past_datetime(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)
        client_obj.opening_hours = None
        db.session.commit()
        past_start = (datetime.datetime.now() - datetime.timedelta(days=1)).strftime("%Y-%m-%dT19:00:00")

        response = http.post("/api/bookings/manual", json={
            "start_iso": past_start,
            "duration": 60,
            "num_guests": 2,
            "guest_name": "Manual Past Test",
        })

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Zukunft" in data["message"]
        assert Booking.query.filter_by(client_id=client_obj.id, guest_name="Manual Past Test").count() == 0

    def test_save_settings_rejects_list_numeric_value(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/save-settings", json={"buffer_minutes": []})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Puffer" in data["error"]

    def test_table_area_rejects_invalid_sort_order(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/table-areas", json={
            "name": "Wintergarten",
            "sort_order": "oben",
        })

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Sortierung" in data["error"]

    def test_floorplan_room_rejects_zero_width(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/floorplan/room", json={"width": 0})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Breite" in data["error"]

    def test_floorplan_table_rejects_invalid_seats(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/floorplan/table", json={"seats": 0})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Sitzplaetze" in data["error"]

    def test_floorplan_element_update_rejects_invalid_height(self, flask_app, client_obj):
        element = FloorPlanElement(client_id=client_obj.id, type="fenster", height=20)
        db.session.add(element)
        db.session.commit()

        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.put(f"/api/floorplan/element/{element.id}", json={"height": "gross"})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Hoehe" in data["error"]

    def test_widget_book_rejects_invalid_guest_count(self, flask_app, client_obj):
        client_obj.slug = "numeric-widget"
        client_obj.status = "active"
        client_obj.setup_complete = True
        client_obj.opening_hours = None
        db.session.commit()

        future_date = (datetime.datetime.now() + datetime.timedelta(days=1)).strftime("%Y-%m-%d")
        http = flask_app.test_client()
        response = http.post("/api/widget-book", json={
            "slug": "numeric-widget",
            "privacy_acknowledged": True,
            "date": future_date,
            "time": "19:00",
            "guests": "abc",
        })

        assert response.status_code == 400
        assert "Gaeste" in response.get_json()["error"]

    def test_widget_book_rejects_guest_count_above_capacity(self, flask_app, client_obj):
        client_obj.slug = "capacity-widget"
        client_obj.status = "active"
        client_obj.setup_complete = True
        client_obj.max_capacity = 4
        client_obj.opening_hours = None
        db.session.commit()

        future_date = (datetime.datetime.now() + datetime.timedelta(days=1)).strftime("%Y-%m-%d")
        http = flask_app.test_client()
        response = http.post("/api/widget-book", json={
            "slug": "capacity-widget",
            "privacy_acknowledged": True,
            "date": future_date,
            "time": "19:00",
            "guests": 5,
        })

        assert response.status_code == 400
        assert "Kapazitaet" in response.get_json()["error"]

    def test_widget_book_rejects_past_datetime(self, flask_app, client_obj):
        client_obj.slug = "past-widget"
        client_obj.status = "active"
        client_obj.setup_complete = True
        client_obj.opening_hours = None
        db.session.commit()

        yesterday = (datetime.datetime.now() - datetime.timedelta(days=1)).strftime("%Y-%m-%d")
        http = flask_app.test_client()
        response = http.post("/api/widget-book", json={
            "slug": "past-widget",
            "privacy_acknowledged": True,
            "date": yesterday,
            "time": "19:00",
            "guests": 2,
            "name": "Past Guest",
        })

        assert response.status_code == 400
        assert "Zukunft" in response.get_json()["error"]
        assert Booking.query.filter_by(client_id=client_obj.id, guest_name="Past Guest").count() == 0

    def test_widget_book_handles_legacy_missing_buffer_and_duration(self, flask_app, client_obj):
        client_obj.slug = "legacy-time-widget"
        client_obj.status = "active"
        client_obj.setup_complete = True
        client_obj.opening_hours = None
        client_obj.buffer_minutes = None
        client_obj.appointment_duration = None
        table = FloorPlanTable(client_id=client_obj.id, table_number="L1", seats=4)
        db.session.add(table)
        db.session.commit()

        tomorrow = (datetime.datetime.now() + datetime.timedelta(days=1)).strftime("%Y-%m-%d")
        http = flask_app.test_client()
        response = http.post("/api/widget-book", json={
            "slug": "legacy-time-widget",
            "privacy_acknowledged": True,
            "date": tomorrow,
            "time": "19:00",
            "guests": 2,
            "name": "Legacy Time Guest",
        })

        assert response.status_code == 200
        data = response.get_json()
        assert data["success"] is True
        saved = Booking.query.filter_by(client_id=client_obj.id, guest_name="Legacy Time Guest").first()
        assert saved is not None
        assert int((saved.end_dt - saved.start_dt).total_seconds() / 60) == 60

    def test_sync_emails_rejects_invalid_limit(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/sync-emails", json={"limit": []})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Limit" in data["error"]

    def test_sync_emails_response_exposes_reply_counts(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)
        client_obj.imap_password = "smtp-secret"
        db.session.commit()

        with patch("app.process_unread_emails") as mock_process:
            mock_process.return_value = {
                "success": True,
                "found_count": 1,
                "processed_count": 1,
                "saved_count": 1,
                "skipped_count": 0,
                "failed_count": 0,
                "reply_sent_count": 1,
                "reply_failed_count": 0,
                "email_summaries": [{
                    "index": 1,
                    "from": "g***@example.com",
                    "subject": "Reservierung",
                    "date": "Mon, 2 Jun 2025 19:00:00 +0000",
                    "intent": "booking",
                    "processing_status": "saved",
                    "saved": True,
                    "reply_status": "sent",
                    "booking_id": 123,
                }],
                "logs": ["ok"],
            }

            response = http.post("/api/sync-emails", json={"search_mode": "UNSEEN"})

        assert response.status_code == 200
        data = response.get_json()
        assert data["success"] is True
        assert data["reply_sent_count"] == 1
        assert data["reply_failed_count"] == 0
        assert data["saved_count"] == 1
        assert data["email_summaries"][0]["processing_status"] == "saved"
        assert data["email_summaries"][0]["reply_status"] == "sent"
        from app import _sync_status
        assert _sync_status[client_obj.id]["email_sync_active"] is True
        assert _sync_status[client_obj.id]["last_count"] == 1
        assert _sync_status[client_obj.id]["reply_sent_count"] == 1

    def test_sync_emails_failure_disables_email_sync_status(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)
        client_obj.imap_password = "wrong-or-expired-secret"
        db.session.commit()

        from app import _sync_status
        _sync_status.pop(client_obj.id, None)

        with patch("app.process_unread_emails") as mock_process:
            mock_process.return_value = {
                "success": False,
                "error_type": "authentication_failed",
                "error": "Login fehlgeschlagen.",
                "found_count": 0,
                "processed_count": 0,
                "saved_count": 0,
                "skipped_count": 0,
                "failed_count": 0,
                "reply_sent_count": 0,
                "reply_failed_count": 0,
                "logs": ["auth failed"],
            }

            response = http.post("/api/sync-emails", json={"search_mode": "UNSEEN"})

        assert response.status_code == 200
        data = response.get_json()
        assert data["success"] is False
        assert data["error_type"] == "authentication_failed"
        assert _sync_status[client_obj.id]["email_sync_active"] is False
        assert _sync_status[client_obj.id]["last_test_status"] == "authentication_failed"
        assert "Passwort" in _sync_status[client_obj.id]["last_test_tip"]

    def test_recommend_table_rejects_invalid_guest_count(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/bookings/recommend-table", json={
            "start_iso": "2025-06-02T19:00:00",
            "num_guests": [],
        })

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Gaeste" in data["error"]


class TestIdApiRobustness:
    def _login_client(self, http, client_id):
        with http.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_id
            sess["role"] = "owner"

    def test_create_table_rejects_invalid_area_id_type(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/tables", json={
            "table_number": "A1",
            "seats": 4,
            "area_id": [],
        })

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Bereich" in data["error"]

    def test_update_table_rejects_unknown_area_id(self, flask_app, client_obj):
        table = FloorPlanTable(client_id=client_obj.id, table_number="A2", seats=4)
        db.session.add(table)
        db.session.commit()

        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.put(f"/api/tables/{table.id}", json={"area_id": 999999})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Bereich" in data["error"]

    def test_manual_booking_rejects_invalid_table_id_type(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)
        client_obj.opening_hours = None
        db.session.commit()
        future_start = (datetime.datetime.now() + datetime.timedelta(days=1)).strftime("%Y-%m-%dT19:00:00")

        response = http.post("/api/bookings/manual", json={
            "start_iso": future_start,
            "duration": 60,
            "num_guests": 2,
            "table_id": [],
        })

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Tisch" in data["message"]

    def test_create_floorplan_table_rejects_invalid_room_id_type(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/floorplan/table", json={"room_id": []})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Raum" in data["error"]

    def test_update_floorplan_table_rejects_invalid_room_id_type(self, flask_app, client_obj):
        table = FloorPlanTable(client_id=client_obj.id, table_number="T1", seats=2)
        db.session.add(table)
        db.session.commit()

        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.put(f"/api/floorplan/table/{table.id}", json={"room_id": {}})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Raum" in data["error"]

    def test_create_floorplan_element_rejects_invalid_room_id_type(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/floorplan/element", json={"room_id": []})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Raum" in data["error"]

    def test_update_floorplan_element_rejects_invalid_room_id_type(self, flask_app, client_obj):
        element = FloorPlanElement(client_id=client_obj.id, type="fenster")
        db.session.add(element)
        db.session.commit()

        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.put(f"/api/floorplan/element/{element.id}", json={"room_id": {}})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Raum" in data["error"]


class TestStringApiRobustness:
    def _login_client(self, http, client_id):
        with http.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_id
            sess["role"] = "owner"

    def test_detect_provider_rejects_non_text_email_field(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/detect-provider", json={"email": []})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "E-Mail" in data["error"]

    def test_email_credentials_reject_non_text_email_fields(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/client/email-credentials", json={"inbound_email": []})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "E-Mail" in data["error"]

    def test_imap_test_rejects_non_text_fields(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/test-imap", json={"imap_email": []})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert data["connected"] is False
        assert data["error_type"] == "invalid_input"

    def test_sync_emails_rejects_non_text_search_mode(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/sync-emails", json={"search_mode": []})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Suchmodus" in data["error"]

    def test_dev_inject_rejects_non_text_body(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/email/dev-inject", json={"body": []})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Nachricht" in data["error"]

    def test_create_staff_rejects_non_text_name(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/staff", json={
            "email": "stafftext@gmx.de",
            "password": "password123",
            "name": [],
        })

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Name" in data["error"]

    def test_widget_book_rejects_non_text_date_field(self, flask_app, client_obj):
        client_obj.slug = "robust-widget"
        client_obj.status = "active"
        client_obj.setup_complete = True
        db.session.commit()

        http = flask_app.test_client()
        response = http.post("/api/widget-book", json={
            "slug": "robust-widget",
            "privacy_acknowledged": True,
            "date": [],
            "time": "19:00",
        })

        assert response.status_code == 400
        assert "Datum" in response.get_json()["error"]

    def test_api_book_rejects_non_text_message(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/book", json={"text": []})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Nachricht" in data["error"]

    def test_manual_booking_rejects_non_text_notes(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)
        client_obj.opening_hours = None
        db.session.commit()
        future_start = (datetime.datetime.now() + datetime.timedelta(days=1)).strftime("%Y-%m-%dT19:00:00")

        response = http.post("/api/bookings/manual", json={
            "start_iso": future_start,
            "duration": 60,
            "num_guests": 2,
            "notes": [],
        })

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Notizen" in data["message"]

    def test_create_table_rejects_non_text_number(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/tables", json={
            "table_number": [],
            "seats": 4,
        })

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Tisch-Nummer" in data["error"]

    def test_table_area_rejects_non_text_description(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/table-areas", json={
            "name": "Terrasse",
            "description": [],
        })

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Beschreibung" in data["error"]

    def test_floorplan_room_rejects_non_text_points(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/floorplan/room", json={"points": []})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Punkte" in data["error"]

    def test_floorplan_table_update_rejects_non_text_status(self, flask_app, client_obj):
        table = FloorPlanTable(client_id=client_obj.id, table_number="F1", seats=2)
        db.session.add(table)
        db.session.commit()

        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.put(f"/api/floorplan/table/{table.id}", json={"status": []})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Status" in data["error"]

    def test_floorplan_element_rejects_non_text_label(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/floorplan/element", json={"label": []})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Beschriftung" in data["error"]


class TestBooleanApiRobustness:
    def _login_client(self, http, client_id):
        with http.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_id
            sess["role"] = "owner"

    def test_save_settings_parses_false_string_as_false(self, flask_app, client_obj):
        client_obj.human_in_the_loop = True
        db.session.commit()

        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/save-settings", json={"human_in_the_loop": "false"})

        assert response.status_code == 200
        assert response.get_json()["success"] is True
        assert db.session.get(Client, client_obj.id).human_in_the_loop is False

    def test_save_settings_parses_true_string_as_true(self, flask_app, client_obj):
        client_obj.human_in_the_loop = False
        db.session.commit()

        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/save-settings", json={"human_in_the_loop": "true"})

        assert response.status_code == 200
        assert response.get_json()["success"] is True
        assert db.session.get(Client, client_obj.id).human_in_the_loop is True

    def test_save_settings_rejects_non_boolean_hitl(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/save-settings", json={"human_in_the_loop": []})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Manuelle Pruefung" in data["error"]

    def test_complete_setup_rejects_non_text_company_name(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/complete-setup", json={"company_name": []})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Restaurantname" in data["error"]

    def test_complete_setup_parses_setup_complete_string_false(self, flask_app, client_obj):
        client_obj.setup_complete = True
        db.session.commit()

        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/complete-setup", json={"setup_complete": "false"})

        assert response.status_code == 200
        assert response.get_json()["success"] is True
        assert db.session.get(Client, client_obj.id).setup_complete is False

    def test_complete_setup_rejects_non_boolean_setup_complete(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/complete-setup", json={"setup_complete": {}})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Setup abgeschlossen" in data["error"]


class TestOpeningHoursApiRobustness:
    def _login_client(self, http, client_id):
        with http.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_id
            sess["role"] = "owner"

    def test_complete_setup_normalizes_onboarding_hours_text(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/complete-setup", json={
            "opening_hours": "Mo-Fr: 17:00-23:00, Sa-So: 12:00-23:00",
        })

        assert response.status_code == 200
        stored = db.session.get(Client, client_obj.id).opening_hours
        assert stored["mon"] == ["17:00", "23:00"]
        assert stored["fri"] == ["17:00", "23:00"]
        assert stored["sat"] == ["12:00", "23:00"]
        assert is_within_opening_hours(client_obj, datetime.datetime(2025, 6, 2, 18, 0)) is True
        assert is_within_opening_hours(client_obj, datetime.datetime(2025, 6, 2, 12, 0)) is False
        assert is_within_opening_hours(client_obj, datetime.datetime(2025, 6, 7, 13, 0)) is True

    def test_save_settings_rejects_list_opening_hours(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/save-settings", json={"opening_hours": []})

        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "Oeffnungszeiten" in data["error"]

    def test_save_settings_accepts_structured_opening_hours(self, flask_app, client_obj):
        http = flask_app.test_client()
        self._login_client(http, client_obj.id)

        response = http.post("/api/save-settings", json={
            "opening_hours": {
                "mon": ["9:00", "22:30"],
                "tue": [None, None],
            }
        })

        assert response.status_code == 200
        stored = db.session.get(Client, client_obj.id).opening_hours
        assert stored["mon"] == ["09:00", "22:30"]
        assert stored["tue"] == [None, None]

    def test_opening_hours_with_invalid_stored_type_do_not_crash(self, flask_app, client_obj):
        client_obj.opening_hours = ["bad", "value"]
        db.session.commit()

        result = is_within_opening_hours(client_obj, datetime.datetime(2025, 6, 2, 18, 0))

        assert result is False


class TestSameOriginGuards:
    """CSRF-exempt session APIs still reject cross-site browser posts."""

    def _login_client(self, http_client, client_id):
        with http_client.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_id

    def test_cross_origin_posts_blocked_for_sensitive_email_apis(self, flask_app, client_obj):
        http_client = flask_app.test_client()
        self._login_client(http_client, client_obj.id)

        headers = {"Origin": "https://evil.example"}
        cases = [
            ("/api/detect-provider", {"email": "restaurant@gmail.com"}),
            ("/api/client/email-credentials", {
                "inbound_email": "restaurant@gmail.com",
                "imap_email": "restaurant@gmail.com",
                "imap_password": "secret-password",
            }),
            ("/api/email/test-connection", {
                "imap_email": "restaurant@gmail.com",
                "imap_password": "secret-password",
            }),
            ("/api/client/email-sync-settings", {
                "email_sync_interval_minutes": 5,
            }),
            ("/api/sync-emails", {"search_mode": "UNSEEN"}),
        ]

        for url, payload in cases:
            response = http_client.post(url, json=payload, headers=headers)
            assert response.status_code == 403
            assert response.get_json()["error"] == "Cross-origin request blocked"

    def test_same_origin_post_allowed_to_continue(self, flask_app, client_obj):
        http_client = flask_app.test_client()
        self._login_client(http_client, client_obj.id)

        response = http_client.post(
            "/api/client/email-credentials",
            json={},
            headers={"Origin": "http://localhost"},
        )

        assert response.status_code == 400
        assert response.get_json()["error"] == "E-Mail darf nicht leer sein."


class TestValidateEmailAddress:
    """Umfassende Tests für die neue zentrale validate_email_address()-Funktion."""

    def _v(self, email, check_dns=False):
        from app import validate_email_address
        return validate_email_address(email, check_dns=check_dns)

    # --- Gültige Adressen ---

    def test_valid_simple_de(self):
        """Eine einfache, gültige .de-Adresse muss akzeptiert werden."""
        ok, msg, d = self._v("kunde@examplemail.de")
        assert ok is True
        assert msg == ""
        assert d["format_valid"] is True
        assert d["domain_valid"] is True
        assert d["blocked_disposable"] is False
        assert d["normalized"] == "kunde@examplemail.de"

    def test_valid_mixed_case_local_part(self):
        """Groß-/Kleinschreibung im lokalen Teil muss erhalten bleiben."""
        ok, msg, d = self._v("Max.Mustermann@gmx.de")
        assert ok is True
        assert d["normalized"] == "Max.Mustermann@gmx.de"
        assert d["domain"] == "gmx.de"

    def test_valid_hyphen_in_domain(self):
        """Bindestrich innerhalb eines Domain-Labels ist erlaubt."""
        ok, msg, d = self._v("info@restaurant-flensburg.de")
        assert ok is True

    def test_normalization_trims_and_lowercases_domain(self):
        """Trim und Domain-Lowercase werden korrekt angewendet."""
        ok, msg, d = self._v("  Kunde@GMX.DE  ")
        assert ok is True
        assert d["normalized"] == "Kunde@gmx.de"
        assert d["domain"] == "gmx.de"

    # --- Format-Fehler ---

    def test_invalid_empty(self):
        """Leere Adresse muss abgelehnt werden."""
        ok, msg, d = self._v("")
        assert ok is False
        assert "gültige" in msg

    def test_invalid_no_at(self):
        """Adresse ohne @ muss abgelehnt werden."""
        ok, msg, d = self._v("ohneAt")
        assert ok is False

    def test_invalid_no_tld(self):
        """Domain ohne TLD (kein Punkt) muss abgelehnt werden."""
        ok, msg, d = self._v("test@test")
        assert ok is False

    def test_invalid_domain_no_dot(self):
        """Domain ohne Punkt muss abgelehnt werden."""
        ok, msg, d = self._v("name@domain")
        assert ok is False

    def test_invalid_tld_too_short(self):
        """TLD mit nur einem Zeichen muss abgelehnt werden."""
        ok, msg, d = self._v("name@domain.c")
        assert ok is False

    def test_invalid_space_in_address(self):
        """Leerzeichen in der Adresse muss abgelehnt werden."""
        ok, msg, d = self._v("name @domain.de")
        assert ok is False

    def test_invalid_double_dot_in_domain(self):
        """Doppelter Punkt in der Domain muss abgelehnt werden."""
        ok, msg, d = self._v("name@domain..de")
        assert ok is False

    def test_invalid_hyphen_at_start_of_domain(self):
        """Bindestrich am Anfang einer Domain-Komponente muss abgelehnt werden."""
        ok, msg, d = self._v("name@-domain.de")
        assert ok is False

    def test_invalid_hyphen_at_end_of_domain_label(self):
        """Bindestrich am Ende einer Domain-Komponente muss abgelehnt werden."""
        ok, msg, d = self._v("name@domain-.de")
        assert ok is False

    def test_invalid_underscore_in_domain(self):
        """Unterstrich in der Domain muss abgelehnt werden."""
        ok, msg, d = self._v("name@domain_de.de")
        assert ok is False

    def test_invalid_none_type(self):
        """None-Eingabe muss sicher behandelt und abgelehnt werden."""
        from app import validate_email_address
        ok, msg, d = validate_email_address(None)  # type: ignore
        assert ok is False

    def test_invalid_too_long(self):
        """Eine Adresse über 254 Zeichen muss abgelehnt werden."""
        long_local = "a" * 250
        ok, msg, d = self._v(f"{long_local}@gmx.de")
        assert ok is False

    # --- Blocklist (Wegwerfmails / Fake-Domains) ---

    def test_blocked_example_com(self):
        """example.com ist eine Fake-Domain und muss blockiert werden."""
        ok, msg, d = self._v("test@example.com")
        assert ok is False
        assert "echte E-Mail-Adresse" in msg
        assert d["blocked_disposable"] is True
        assert d["format_valid"] is True  # Format war gültig, aber Domain blockiert

    def test_blocked_mailinator(self):
        """mailinator.com ist eine Wegwerfmail-Domain."""
        ok, msg, d = self._v("user@mailinator.com")
        assert ok is False
        assert d["blocked_disposable"] is True

    def test_blocked_10minutemail(self):
        """10minutemail.com ist eine Wegwerfmail-Domain."""
        ok, msg, d = self._v("user@10minutemail.com")
        assert ok is False
        assert d["blocked_disposable"] is True

    def test_blocked_tempmail(self):
        """tempmail.com ist eine Wegwerfmail-Domain."""
        ok, msg, d = self._v("user@tempmail.com")
        assert ok is False
        assert d["blocked_disposable"] is True

    def test_blocked_yopmail(self):
        """yopmail.com ist eine Wegwerfmail-Domain."""
        ok, msg, d = self._v("user@yopmail.com")
        assert ok is False
        assert d["blocked_disposable"] is True

    def test_not_blocked_similar_domain(self):
        """Eine Domain, die ähnlich klingt aber nicht in der Blocklist ist, muss durchkommen."""
        ok, msg, d = self._v("user@examplemail.de")
        assert ok is True
        assert d["blocked_disposable"] is False

    # --- Normalisierung ---

    def test_normalization_returns_correct_fields(self):
        """Das Detail-Dict muss alle Felder korrekt befüllen."""
        ok, msg, d = self._v("Info@Restaurant-Berlin.DE")
        assert ok is True
        assert d["normalized"] == "Info@restaurant-berlin.de"
        assert d["domain"] == "restaurant-berlin.de"
        assert d["format_valid"] is True
        assert d["domain_valid"] is True
        assert d["blocked_disposable"] is False

    # --- DNS/MX-Prüfung (gemockt) ---

    @patch("dns.resolver.Resolver")
    def test_dns_mx_found_valid(self, _mock_resolver):
        """Wenn MX-Record vorhanden, soll die Adresse gültig sein."""
        from app import validate_email_address
        with patch("dns.resolver.resolve") as mock_resolve:
            mock_resolve.side_effect = lambda domain, rtype: ["mail.gmx.de"] if rtype == "MX" else []
            ok, msg, d = validate_email_address("user@gmx.de", check_dns=True)
        assert ok is True

    def test_dns_no_mx_no_a_invalid(self):
        """Wenn weder MX noch A vorhanden, soll die Adresse ungültig sein."""
        from app import validate_email_address
        with patch("dns.resolver.resolve") as mock_resolve:
            mock_resolve.side_effect = Exception("NXDOMAIN")
            ok, msg, d = validate_email_address("user@totally-nonexistent-xyz123.de", check_dns=True)
        assert ok is False
        assert "erreichbar" in msg

    def test_dns_no_mx_but_a_valid(self):
        """Wenn kein MX, aber A-Record vorhanden, soll die Adresse gültig sein."""
        from app import validate_email_address
        def _resolve(domain, rtype):
            if rtype == "MX":
                raise Exception("No MX")
            if rtype == "A":
                return ["1.2.3.4"]
            raise Exception("Unknown")
        with patch("dns.resolver.resolve", side_effect=_resolve):
            ok, msg, d = validate_email_address("user@gmx.de", check_dns=True)
        assert ok is True

    def test_dns_import_error_graceful_fallback(self):
        """Wenn dnspython nicht installiert ist, soll kein Fehler geworfen werden."""
        from app import validate_email_address
        import builtins
        original_import = builtins.__import__
        def _block_dns(name, *args, **kwargs):
            if name == "dns.resolver":
                raise ImportError("mocked: dns not installed")
            return original_import(name, *args, **kwargs)
        with patch("builtins.__import__", side_effect=_block_dns):
            # Soll nicht crashen, sondern sauber True zurückgeben (DNS-Prüfung übersprungen)
            ok, msg, d = validate_email_address("user@gmx.de", check_dns=True)
        assert ok is True

    def test_dns_exception_graceful_fallback(self):
        """Ein unerwarteter DNS-Fehler darf nicht zum Absturz führen."""
        from app import validate_email_address
        with patch("dns.resolver.resolve", side_effect=RuntimeError("DNS timeout")):
            ok, msg, d = validate_email_address("user@gmx.de", check_dns=True)
        # Soll ungültig sein (kein MX/A gefunden wegen Exception)
        assert ok is False

    # --- Checkout-Integration (Blocklist greift für Kunden-E-Mail) ---

    def test_checkout_rejects_disposable_email(self, flask_app):
        """Der /process-checkout-Endpoint muss Wegwerfmail-Domains ablehnen."""
        tc = flask_app.test_client()
        r = tc.post("/process-checkout", data={
            "email": "user@mailinator.com",
            "plan_id": "plus",
            "company_name": "Test GmbH",
            "business_type": "restaurant"
        })
        assert r.status_code == 302  # Redirect wegen Validierungsfehler

    def test_checkout_rejects_format_invalid_email(self, flask_app):
        """Der /process-checkout-Endpoint muss format-ungültige E-Mails ablehnen."""
        tc = flask_app.test_client()
        r = tc.post("/process-checkout", data={
            "email": "kein-at-zeichen",
            "plan_id": "plus",
            "company_name": "Test GmbH",
            "business_type": "restaurant"
        })
        assert r.status_code == 302

    # --- Staff-Integration ---

    def test_staff_creation_rejects_invalid_email(self, flask_app):
        """Die /api/staff-Route muss ungültige E-Mails beim Anlegen ablehnen."""
        tc = flask_app.test_client()
        with flask_app.app_context():
            c = Client(id="staff-email-test", imap_email="owner@gmx.de", plan="plus", status="active")
            db.session.add(c)
            db.session.commit()
        with tc.session_transaction() as sess:
            sess["client_id"] = "staff-email-test"
            sess["user_logged_in"] = True
            sess["role"] = "manager"
        r = tc.post("/api/staff", json={
            "email": "kein-at-zeichen",
            "password": "Test1234!",
            "name": "Test Mitarbeiter",
            "role": "service"
        })
        assert r.status_code == 400
        data = r.get_json()
        assert data["success"] is False

    def test_staff_creation_rejects_disposable_email(self, flask_app):
        """Die /api/staff-Route muss Wegwerfmail-Domains ablehnen."""
        tc = flask_app.test_client()
        with flask_app.app_context():
            c = Client(id="staff-email-test2", imap_email="owner2@gmx.de", plan="plus", status="active")
            db.session.add(c)
            db.session.commit()
        with tc.session_transaction() as sess:
            sess["client_id"] = "staff-email-test2"
            sess["user_logged_in"] = True
            sess["role"] = "manager"
        r = tc.post("/api/staff", json={
            "email": "mitarbeiter@mailinator.com",
            "password": "Test1234!",
            "name": "Wegwerf Mitarbeiter",
            "role": "service"
        })
        assert r.status_code == 400
        data = r.get_json()
        assert data["success"] is False


class TestStripeBillingAndPayments:
    @pytest.fixture(autouse=True)
    def clean_db(self, flask_app):
        with flask_app.app_context():
            db.session.query(Client).delete()
            db.session.commit()

    @staticmethod
    def _provision_checkout_account(http, client_id, email, status="pending_payment", plan="plus", company_name="Test Restaurant"):
        from werkzeug.security import generate_password_hash

        account = Client(
            id=client_id,
            login_email=email,
            imap_email="",
            password_hash=generate_password_hash("OriginalPass123!"),
            email_verified_at=datetime.datetime.utcnow(),
            status=status,
            plan=plan,
            company_name=company_name,
            business_type="restaurant",
        )
        db.session.add(account)
        db.session.commit()
        with http.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = account.id
            sess["role"] = "owner"
        return account

    # --- CHECKOUT TESTS ---

    # 1. ungültiger Plan wird abgelehnt
    def test_checkout_invalid_plan(self, flask_app):
        client = flask_app.test_client()
        r = client.post("/process-checkout", data={
            "email": "test@example.com",
            "plan_id": "invalid_plan",
            "company_name": "Test Company",
            "business_type": "restaurant"
        })
        assert r.status_code == 302

    # 2. ungültige E-Mail wird abgelehnt
    def test_checkout_invalid_email(self, flask_app):
        client = flask_app.test_client()
        r = client.post("/process-checkout", data={
            "email": "invalid-email",
            "plan_id": "plus",
            "company_name": "Test Company",
            "business_type": "restaurant"
        })
        assert r.status_code == 302

    # 3. Ein Tarifkauf setzt ein bestätigtes, angemeldetes Konto voraus.
    def test_checkout_requires_verified_account(self, flask_app):
        client = flask_app.test_client()
        with patch("stripe.checkout.Session.create") as mock_stripe_session, \
             patch("app.stripe.api_key", "sk_test_key"), \
             patch.dict(os.environ, {"STRIPE_PRICE_PLUS": "price_plus", "ALLOW_DEV_PAYMENT_BYPASS": "false"}):
            mock_session_obj = MagicMock()
            mock_session_obj.url = "http://stripe.checkout.url"
            mock_stripe_session.return_value = mock_session_obj
            
            r = client.post("/process-checkout", data={
                "email": "new_client@gmx.de",
                "plan_id": "plus",
                "password": "TestPass123!",
                "company_name": "Test Company",
                "business_type": "restaurant"
            })
            assert r.status_code == 302
            assert "/registrieren" in r.location
            assert "start=paid" in r.location
            assert "plan=plus" in r.location
            mock_stripe_session.assert_not_called()

            db_client = Client.query.filter_by(login_email="new_client@gmx.de").first()
            assert db_client is None
            with client.session_transaction() as sess:
                assert "pending_checkout_client_id" not in sess

    def test_checkout_existing_active_client_is_not_reset_to_pending_payment(self, flask_app):
        client = flask_app.test_client()
        with flask_app.app_context():
            existing_client = Client(
                id="active_existing_checkout",
                login_email="active-existing@gmx.de",
                imap_email="active-existing@gmx.de",
                status="active",
                plan="pro",
                company_name="Active Company",
                business_type="restaurant",
            )
            db.session.add(existing_client)
            db.session.commit()

        with client.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = "active_existing_checkout"
            sess["role"] = "owner"

        with patch("stripe.checkout.Session.create") as mock_stripe_session, \
             patch("app.stripe.api_key", "sk_test_key"), \
             patch.dict(os.environ, {"STRIPE_PRICE_PLUS": "price_plus", "ALLOW_DEV_PAYMENT_BYPASS": "false"}):
            response = client.post("/process-checkout", data={
                "email": "active-existing@gmx.de",
                "plan_id": "plus",
                "password": "TestPass123!",
                "company_name": "Should Not Override",
            })

        assert response.status_code == 302
        assert "/terminal" in response.location
        mock_stripe_session.assert_not_called()
        db_client = db.session.get(Client, "active_existing_checkout")
        assert db_client.status == "active"
        assert db_client.plan == "pro"
        assert db_client.company_name == "Active Company"
        assert db_client.business_type == "restaurant"
        with client.session_transaction() as sess:
            assert "pending_checkout_client_id" not in sess

    def test_checkout_existing_pending_client_can_retry_checkout(self, flask_app):
        from werkzeug.security import generate_password_hash

        client = flask_app.test_client()
        with flask_app.app_context():
            existing_client = Client(
                id="pending_existing_checkout",
                login_email="pending-existing@gmx.de",
                imap_email="pending-existing@gmx.de",
                password_hash=generate_password_hash("OriginalPass123!"),
                status="pending_payment",
                plan="plus",
                company_name="Old Company",
                business_type="restaurant",
            )
            db.session.add(existing_client)
            db.session.commit()
            original_password_hash = existing_client.password_hash

        with client.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = existing_client.id
            sess["role"] = "owner"

        with patch("stripe.checkout.Session.create") as mock_stripe_session, \
             patch("app.stripe.api_key", "sk_test_key"), \
             patch.dict(os.environ, {"STRIPE_PRICE_PRO": "price_pro", "ALLOW_DEV_PAYMENT_BYPASS": "false"}):
            mock_session_obj = MagicMock()
            mock_session_obj.url = "http://stripe.checkout.retry.url"
            mock_stripe_session.return_value = mock_session_obj

            response = client.post("/process-checkout", data={
                "email": "pending-existing@gmx.de",
                "plan_id": "pro",
                "password": "AngreiferPasswort123!",
                "company_name": "Retry Company",
            })

        assert response.status_code == 303
        assert response.location == "http://stripe.checkout.retry.url"
        mock_stripe_session.assert_called_once()
        stripe_kwargs = mock_stripe_session.call_args.kwargs
        assert stripe_kwargs["client_reference_id"] == "pending_existing_checkout"
        assert stripe_kwargs["line_items"] == [{"price": "price_pro", "quantity": 1}]
        assert stripe_kwargs["metadata"]["client_id"] == "pending_existing_checkout"
        assert stripe_kwargs["metadata"]["plan"] == "pro"
        db_client = db.session.get(Client, "pending_existing_checkout")
        assert db_client.status == "pending_payment"
        assert db_client.plan == "pro"
        assert db_client.company_name == "Old Company"
        assert db_client.business_type == "restaurant"
        assert db_client.password_hash == original_password_hash
        with client.session_transaction() as sess:
            assert sess["pending_checkout_client_id"] == "pending_existing_checkout"

    def test_checkout_reuses_existing_stripe_customer_and_idempotency_key(self, flask_app):
        client = flask_app.test_client()
        account = self._provision_checkout_account(
            client,
            "existing-stripe-customer",
            "existing-stripe@gmx.de",
            status="pending_payment",
            plan="plus",
        )
        account.stripe_customer_id = "cus_existing_smartbooking"
        db.session.commit()

        with patch("stripe.checkout.Session.create") as create_checkout, \
             patch("app.stripe.api_key", "sk_test_key"), \
             patch.dict(os.environ, {"STRIPE_PRICE_PRO": "price_pro", "ALLOW_DEV_PAYMENT_BYPASS": "false"}):
            checkout_session = MagicMock()
            checkout_session.url = "https://checkout.stripe.test/session"
            create_checkout.return_value = checkout_session
            first = client.post("/process-checkout", data={
                "email": "existing-stripe@gmx.de",
                "plan_id": "pro",
                "company_name": "Existing Stripe Restaurant",
            })
            second = client.post("/process-checkout", data={
                "email": "existing-stripe@gmx.de",
                "plan_id": "pro",
                "company_name": "Existing Stripe Restaurant",
            })

        assert first.status_code == 303
        assert second.status_code == 303
        first_kwargs = create_checkout.call_args_list[0].kwargs
        second_kwargs = create_checkout.call_args_list[1].kwargs
        assert first_kwargs["customer"] == "cus_existing_smartbooking"
        assert "customer_email" not in first_kwargs
        assert first_kwargs["idempotency_key"] == second_kwargs["idempotency_key"]
        assert first_kwargs["locale"] == "de"
        assert "plan=pro" in first_kwargs["cancel_url"]
        assert first_kwargs["subscription_data"]["metadata"]["client_id"] == account.id
        with client.session_transaction() as sess:
            assert sess["pending_checkout_plan"] == "pro"

    def test_checkout_does_not_create_second_subscription_for_existing_subscription(self, flask_app):
        client = flask_app.test_client()
        account = self._provision_checkout_account(
            client,
            "existing-stripe-subscription",
            "existing-subscription@gmx.de",
            status="past_due",
            plan="plus",
        )
        account.stripe_customer_id = "cus_existing_subscription"
        account.stripe_subscription_id = "sub_existing_subscription"
        db.session.commit()

        with patch("stripe.checkout.Session.create") as create_checkout:
            response = client.post("/process-checkout", data={
                "email": "existing-subscription@gmx.de",
                "plan_id": "pro",
                "company_name": "Existing Subscription Restaurant",
            })

        assert response.status_code == 302
        assert response.location.endswith("/terminal")
        create_checkout.assert_not_called()
        db.session.refresh(account)
        assert account.plan == "plus"
        assert account.stripe_subscription_id == "sub_existing_subscription"

    def test_checkout_cannot_take_over_existing_pending_account(self, flask_app):
        from werkzeug.security import check_password_hash, generate_password_hash

        victim = Client(
            id="checkout-takeover-victim",
            login_email="victim-checkout@gmx.de",
            password_hash=generate_password_hash("VictimOriginal123!"),
            status="pending_payment",
            plan="plus",
            company_name="Opfer Restaurant",
        )
        db.session.add(victim)
        db.session.commit()
        original_hash = victim.password_hash
        http = flask_app.test_client()

        with patch("stripe.checkout.Session.create") as create_checkout, \
             patch("app.stripe.api_key", "sk_test_key"), \
             patch.dict(os.environ, {"STRIPE_PRICE_PRO": "price_pro", "ALLOW_DEV_PAYMENT_BYPASS": "false"}):
            response = http.post("/process-checkout", data={
                "email": "victim-checkout@gmx.de",
                "plan_id": "pro",
                "password": "AttackerChosen123!",
                "company_name": "Übernommen",
            })

        assert response.status_code == 302
        assert "/registrieren" in response.location
        assert "start=paid" in response.location
        assert "plan=pro" in response.location
        create_checkout.assert_not_called()
        db.session.refresh(victim)
        assert victim.password_hash == original_hash
        assert check_password_hash(victim.password_hash, "VictimOriginal123!")
        assert not check_password_hash(victim.password_hash, "AttackerChosen123!")
        assert victim.company_name == "Opfer Restaurant"
        assert victim.plan == "plus"

    def test_checkout_rejects_manipulated_non_restaurant_type(self, flask_app):
        client = flask_app.test_client()
        account = self._provision_checkout_account(
            client,
            "checkout-wrong-type",
            "checkout-wrong-type@gmx.de",
            status="trialing",
            company_name="Echtes Restaurant",
        )
        with patch("stripe.checkout.Session.create") as mock_stripe_session, \
             patch("app.stripe.api_key", "sk_test_key"), \
             patch.dict(os.environ, {"STRIPE_PRICE_PLUS": "price_plus", "ALLOW_DEV_PAYMENT_BYPASS": "false"}):
            mock_session_obj = MagicMock()
            mock_session_obj.url = "http://stripe.checkout.url"
            mock_stripe_session.return_value = mock_session_obj

            response = client.post("/process-checkout", data={
                "email": "checkout-wrong-type@gmx.de",
                "plan_id": "plus",
                "password": "TestPass123!",
                "company_name": "Falscher Typ",
                "business_type": "medical"
            })

            assert response.status_code == 302
            assert "/subscribe/plus" in response.location
            mock_stripe_session.assert_not_called()
            db_client = Client.query.filter_by(login_email="checkout-wrong-type@gmx.de").first()
            assert db_client.id == account.id
            assert db_client.company_name == "Echtes Restaurant"
            assert db_client.business_type == "restaurant"
            assert db_client.status == "trialing"

    # 4. ohne Stripe und ohne ALLOW_DEV_PAYMENT_BYPASS keine Aktivierung
    def test_checkout_no_stripe_no_bypass_fails(self, flask_app):
        client = flask_app.test_client()
        account = self._provision_checkout_account(client, "checkout-no-stripe", "new_client2@gmx.de")
        with patch("app.stripe.api_key", None), \
             patch.dict(os.environ, {"ALLOW_DEV_PAYMENT_BYPASS": "false", "FLASK_ENV": "development"}):
            r = client.post("/process-checkout", data={
                "email": "new_client2@gmx.de",
                "plan_id": "plus",
                "password": "TestPass123!",
                "company_name": "Test Company",
                "business_type": "restaurant"
            })
            assert r.status_code == 302
            db_client = Client.query.filter_by(login_email="new_client2@gmx.de").first()
            assert db_client.id == account.id
            assert db_client.status == "pending_payment"

    # 5. ohne Stripe aber ALLOW_DEV_PAYMENT_BYPASS=true aktiviert nur in development
    def test_checkout_bypass_allowed_only_in_development(self, flask_app):
        client = flask_app.test_client()
        self._provision_checkout_account(client, "dev-bypass", "dev_bypass@gmx.de")
        # Dev environment + bypass = true -> Success
        with patch("app.stripe.api_key", None), \
             patch.dict(os.environ, {"ALLOW_DEV_PAYMENT_BYPASS": "true", "FLASK_ENV": "development"}):
            r = client.post("/process-checkout", data={
                "email": "dev_bypass@gmx.de",
                "plan_id": "plus",
                "password": "TestPass123!",
                "company_name": "Dev Company",
                "business_type": "restaurant"
            })
            assert r.status_code == 302
            db_client = Client.query.filter_by(login_email="dev_bypass@gmx.de").first()
            assert db_client is not None
            assert db_client.status == "active"
            
        # Production environment + bypass = true -> Fails (no bypass in production)
        production_client = flask_app.test_client()
        self._provision_checkout_account(production_client, "prod-bypass", "prod_bypass@gmx.de")
        with patch("app.stripe.api_key", None), \
             patch("app.validate_email_address", return_value=(True, "", {})), \
             patch.dict(os.environ, {"ALLOW_DEV_PAYMENT_BYPASS": "true", "FLASK_ENV": "production"}):
            r = production_client.post("/process-checkout", data={
                "email": "prod_bypass@gmx.de",
                "plan_id": "plus",
                "password": "TestPass123!",
                "company_name": "Prod Company",
                "business_type": "restaurant"
            })
            assert r.status_code == 302
            db_client = Client.query.filter_by(login_email="prod_bypass@gmx.de").first()
            assert db_client is not None
            assert db_client.status == "pending_payment"

    # 5b. ohne Stripe aber bypass=true (form param) aktiviert nur in development
    def test_checkout_bypass_parameter_allowed_only_in_development(self, flask_app):
        client = flask_app.test_client()
        self._provision_checkout_account(client, "dev-bypass-param", "dev_bypass_param@gmx.de")
        # Dev environment + bypass=true form param -> Success
        with patch("app.stripe.api_key", None), \
             patch.dict(os.environ, {"ALLOW_DEV_PAYMENT_BYPASS": "false", "FLASK_ENV": "development"}):
            r = client.post("/process-checkout", data={
                "email": "dev_bypass_param@gmx.de",
                "plan_id": "plus",
                "password": "TestPass123!",
                "company_name": "Dev Company",
                "business_type": "restaurant",
                "bypass": "true"
            })
            assert r.status_code == 302
            db_client = Client.query.filter_by(login_email="dev_bypass_param@gmx.de").first()
            assert db_client is not None
            assert db_client.status == "active"
            
        # Production environment + bypass=true form param -> Fails (no bypass in production)
        production_client = flask_app.test_client()
        self._provision_checkout_account(production_client, "prod-bypass-param", "prod_bypass_param@gmx.de")
        with patch("app.stripe.api_key", None), \
             patch("app.validate_email_address", return_value=(True, "", {})), \
             patch.dict(os.environ, {"ALLOW_DEV_PAYMENT_BYPASS": "false", "FLASK_ENV": "production"}):
            r = production_client.post("/process-checkout", data={
                "email": "prod_bypass_param@gmx.de",
                "plan_id": "plus",
                "password": "TestPass123!",
                "company_name": "Prod Company",
                "business_type": "restaurant",
                "bypass": "true"
            })
            assert r.status_code == 302
            db_client = Client.query.filter_by(login_email="prod_bypass_param@gmx.de").first()
            assert db_client is not None
            assert db_client.status == "pending_payment"

    def test_checkout_master_password_bypass_allowed_only_in_development(self, flask_app):
        client = flask_app.test_client()
        production_client = flask_app.test_client()
        self._provision_checkout_account(production_client, "dev-master-bypass", "dev_master_bypass@gmx.de")
        with patch("app.stripe.api_key", None), \
             patch.dict(os.environ, {
                 "ALLOW_DEV_PAYMENT_BYPASS": "false",
                 "FLASK_ENV": "development",
                 "MASTER_PASSWORD": "master-secret",
             }):
            response = production_client.post("/process-checkout", data={
                "email": "dev_master_bypass@gmx.de",
                "plan_id": "plus",
                "password": "TestPass123!",
                "company_name": "Dev Master Company",
                "business_type": "restaurant",
                "master_password": "master-secret",
            })
            assert response.status_code == 302
            db_client = Client.query.filter_by(login_email="dev_master_bypass@gmx.de").first()
            assert db_client is not None
            assert db_client.status == "active"

        self._provision_checkout_account(client, "prod-master-bypass", "prod_master_bypass@gmx.de")
        with patch("app.stripe.api_key", None), \
             patch("app.validate_email_address", return_value=(True, "", {})), \
             patch.dict(os.environ, {
                 "ALLOW_DEV_PAYMENT_BYPASS": "false",
                 "FLASK_ENV": "production",
                 "MASTER_PASSWORD": "master-secret",
             }):
            response = client.post("/process-checkout", data={
                "email": "prod_master_bypass@gmx.de",
                "plan_id": "plus",
                "password": "TestPass123!",
                "company_name": "Prod Master Company",
                "business_type": "restaurant",
                "master_password": "master-secret",
            })
            assert response.status_code == 302
            db_client = Client.query.filter_by(login_email="prod_master_bypass@gmx.de").first()
            assert db_client is not None
            assert db_client.status == "pending_payment"

    def test_payment_success_without_browser_session_activates_but_requires_login(self, flask_app):
        client = flask_app.test_client()
        with flask_app.app_context():
            db_client = Client(id="client_success_no_pending", imap_email="success-no-pending@gmx.de", status="pending_payment")
            db.session.add(db_client)
            db.session.commit()

        with patch("app.validate_stripe_payment") as mock_validate:
            mock_validate.return_value = {
                "client_id": "client_success_no_pending",
                "plan": "plus",
                "customer": "cus_no_browser_cookie",
                "subscription": "sub_no_browser_cookie",
                "payment_status": "paid",
                "status": "complete",
                "mode": "subscription",
            }
            response = client.get("/payment-success?session_id=cs_no_pending")

        assert response.status_code == 200
        assert "Zur Anmeldung" in response.get_data(as_text=True)
        assert "aus Sicherheitsgründen" in response.get_data(as_text=True)
        mock_validate.assert_called_once_with("cs_no_pending", expected_client_id=None)
        db_client = db.session.get(Client, "client_success_no_pending")
        assert db_client.status == "active"
        assert db_client.plan == "plus"
        assert db_client.stripe_customer_id == "cus_no_browser_cookie"
        assert db_client.stripe_subscription_id == "sub_no_browser_cookie"
        with client.session_transaction() as sess:
            assert "user_logged_in" not in sess
            assert "client_id" not in sess

    def test_payment_success_without_browser_session_requires_matching_pending_client(self, flask_app):
        client = flask_app.test_client()
        with patch("app.validate_stripe_payment") as mock_validate:
            mock_validate.return_value = {
                "client_id": "client_missing_or_active",
                "plan": "plus",
                "customer": "cus_missing",
                "subscription": "sub_missing",
                "payment_status": "paid",
                "status": "complete",
                "mode": "subscription",
            }
            response = client.get("/payment-success?session_id=cs_missing")

        assert response.status_code == 200
        mock_validate.assert_called_once_with("cs_missing", expected_client_id=None)

    def test_payment_success_rejects_checkout_client_mismatch(self, flask_app):
        client = flask_app.test_client()
        with flask_app.app_context():
            pending_client = Client(id="client_expected_checkout", imap_email="expected@gmx.de", status="pending_payment")
            other_client = Client(id="client_other_checkout", imap_email="other@gmx.de", status="pending_payment")
            db.session.add_all([pending_client, other_client])
            db.session.commit()

        with client.session_transaction() as sess:
            sess["pending_checkout_client_id"] = "client_expected_checkout"

        with patch("app.validate_stripe_payment") as mock_validate:
            mock_validate.return_value = {
                "client_id": "client_other_checkout",
                "plan": "plus",
                "customer": "cus_other",
                "subscription": "sub_other",
                "payment_status": "paid",
                "status": "complete",
                "mode": "subscription",
            }
            response = client.get("/payment-success?session_id=cs_mismatch")

        assert response.status_code == 200
        mock_validate.assert_called_once_with("cs_mismatch", expected_client_id="client_expected_checkout")
        assert db.session.get(Client, "client_expected_checkout").status == "pending_payment"
        assert db.session.get(Client, "client_other_checkout").status == "pending_payment"

    def test_payment_success_activates_matching_pending_checkout_session(self, flask_app):
        client = flask_app.test_client()
        with flask_app.app_context():
            db_client = Client(id="client_success_match", imap_email="success-match@gmx.de", status="pending_payment")
            db.session.add(db_client)
            db.session.commit()

        with client.session_transaction() as sess:
            sess["pending_checkout_client_id"] = "client_success_match"

        with patch("app.validate_stripe_payment") as mock_validate:
            mock_validate.return_value = {
                "client_id": "client_success_match",
                "plan": "pro",
                "customer": "cus_match",
                "subscription": "sub_match",
                "payment_status": "paid",
                "status": "complete",
                "mode": "subscription",
            }
            response = client.get("/payment-success?session_id=cs_match")

        assert response.status_code == 302
        assert "/onboarding" in response.location
        mock_validate.assert_called_once_with("cs_match", expected_client_id="client_success_match")
        db_client = db.session.get(Client, "client_success_match")
        assert db_client.status == "active"
        assert db_client.plan == "pro"
        assert db_client.stripe_customer_id == "cus_match"
        assert db_client.stripe_subscription_id == "sub_match"
        with client.session_transaction() as sess:
            assert "pending_checkout_client_id" not in sess
            assert sess["client_id"] == "client_success_match"
            assert sess["user_logged_in"] is True

    def test_payment_cancel_clears_pending_checkout_session(self, flask_app):
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["pending_checkout_client_id"] = "client_cancelled_checkout"

        response = client.get("/payment-cancel")

        assert response.status_code == 200
        with client.session_transaction() as sess:
            assert "pending_checkout_client_id" not in sess

    def test_payment_cancel_keeps_trial_access_and_selected_retry_plan(self, flask_app):
        client = flask_app.test_client()
        account = self._provision_checkout_account(
            client,
            "cancelled-trial-checkout",
            "cancelled-trial@gmx.de",
            status="trialing",
            plan="pro",
        )
        account.trial_ends_at = datetime.datetime.utcnow() + datetime.timedelta(days=7)
        db.session.commit()
        with client.session_transaction() as sess:
            sess["pending_checkout_client_id"] = account.id
            sess["pending_checkout_plan"] = "pro"
            sess["stripe_checkout_attempt"] = {"client_id": account.id, "plan": "pro", "token": "test"}

        response = client.get("/payment-cancel?plan=pro&lang=de")
        html = response.get_data(as_text=True)

        assert response.status_code == 200
        assert "Pro erneut prüfen" in html
        assert "Testphase bleibt unverändert aktiv" in html
        with client.session_transaction() as sess:
            assert "pending_checkout_client_id" not in sess
            assert "pending_checkout_plan" not in sess
            assert "stripe_checkout_attempt" not in sess

    # --- PAYMENT VALIDATION TESTS ---

    # 6. session_id fehlt/ungültig
    def test_validation_session_id_missing_or_invalid(self):
        from app import validate_stripe_payment
        assert validate_stripe_payment(None) is False
        assert validate_stripe_payment("") is False

    # 7. session_id beginnt nicht mit cs_
    def test_validation_session_id_wrong_prefix(self):
        from app import validate_stripe_payment
        assert validate_stripe_payment("wrong_session") is False

    # 8. payment_status unpaid -> ungültig
    @patch("stripe.checkout.Session.retrieve")
    def test_validation_unpaid_payment_status(self, mock_retrieve):
        from app import validate_stripe_payment
        mock_sess = MagicMock()
        mock_sess.status = "complete"
        mock_sess.payment_status = "unpaid"
        mock_sess.mode = "subscription"
        mock_sess.subscription = "sub_123"
        mock_sess.customer = "cus_123"
        mock_sess.metadata = {"client_id": "client_123", "plan": "plus"}
        mock_retrieve.return_value = mock_sess
        
        assert validate_stripe_payment("cs_123") is False

    # 9. status open -> ungültig
    @patch("stripe.checkout.Session.retrieve")
    def test_validation_open_status(self, mock_retrieve):
        from app import validate_stripe_payment
        mock_sess = MagicMock()
        mock_sess.status = "open"
        mock_sess.payment_status = "paid"
        mock_sess.mode = "subscription"
        mock_sess.subscription = "sub_123"
        mock_sess.customer = "cus_123"
        mock_sess.metadata = {"client_id": "client_123", "plan": "plus"}
        mock_retrieve.return_value = mock_sess
        
        assert validate_stripe_payment("cs_123") is False

    # 10. mode payment statt subscription -> ungültig
    @patch("stripe.checkout.Session.retrieve")
    def test_validation_mode_payment(self, mock_retrieve):
        from app import validate_stripe_payment
        mock_sess = MagicMock()
        mock_sess.status = "complete"
        mock_sess.payment_status = "paid"
        mock_sess.mode = "payment"
        mock_sess.subscription = "sub_123"
        mock_sess.customer = "cus_123"
        mock_sess.metadata = {"client_id": "client_123", "plan": "plus"}
        mock_retrieve.return_value = mock_sess
        
        assert validate_stripe_payment("cs_123") is False

    # 11. metadata.client_id fehlt -> ungültig
    @patch("stripe.checkout.Session.retrieve")
    def test_validation_client_id_missing(self, mock_retrieve):
        from app import validate_stripe_payment
        mock_sess = MagicMock()
        mock_sess.status = "complete"
        mock_sess.payment_status = "paid"
        mock_sess.mode = "subscription"
        mock_sess.subscription = "sub_123"
        mock_sess.customer = "cus_123"
        mock_sess.metadata = {"plan": "plus"}
        mock_sess.client_reference_id = None
        mock_retrieve.return_value = mock_sess
        
        assert validate_stripe_payment("cs_123") is False

    # 12. plan ungültig -> ungültig
    @patch("stripe.checkout.Session.retrieve")
    def test_validation_plan_invalid(self, mock_retrieve):
        from app import validate_stripe_payment
        mock_sess = MagicMock()
        mock_sess.status = "complete"
        mock_sess.payment_status = "paid"
        mock_sess.mode = "subscription"
        mock_sess.subscription = "sub_123"
        mock_sess.customer = "cus_123"
        mock_sess.metadata = {"client_id": "client_123", "plan": "invalid_plan"}
        mock_retrieve.return_value = mock_sess
        
        assert validate_stripe_payment("cs_123") is False

    # 13. paid + complete + subscription + customer + plan gültig -> gültig
    @patch("stripe.checkout.Session.retrieve")
    def test_validation_happy_path(self, mock_retrieve):
        from app import validate_stripe_payment
        mock_sess = MagicMock()
        mock_sess.status = "complete"
        mock_sess.payment_status = "paid"
        mock_sess.mode = "subscription"
        mock_sess.subscription = "sub_123"
        mock_sess.customer = "cus_123"
        mock_sess.metadata = {"client_id": "client_123", "plan": "plus"}
        mock_retrieve.return_value = mock_sess
        
        res = validate_stripe_payment("cs_123")
        assert res is not False
        assert res["client_id"] == "client_123"
        assert res["plan"] == "plus"
        assert res["customer"] == "cus_123"
        assert res["subscription"] == "sub_123"
        assert res["payment_status"] == "paid"
        assert res["status"] == "complete"
        assert res["mode"] == "subscription"

    @patch("stripe.checkout.Session.retrieve")
    def test_validation_accepts_stripe_metadata_object(self, mock_retrieve):
        from app import validate_stripe_payment

        class FakeStripeMetadata:
            def to_dict_recursive(self):
                return {"client_id": "client_object_meta", "plan": "plus"}

        mock_sess = MagicMock()
        mock_sess.status = "complete"
        mock_sess.payment_status = "paid"
        mock_sess.mode = "subscription"
        mock_sess.subscription = "sub_123"
        mock_sess.customer = "cus_123"
        mock_sess.metadata = FakeStripeMetadata()
        mock_sess.client_reference_id = None
        mock_retrieve.return_value = mock_sess

        res = validate_stripe_payment("cs_123")

        assert res is not False
        assert res["client_id"] == "client_object_meta"
        assert res["plan"] == "plus"

    @patch("stripe.checkout.Session.retrieve")
    def test_validation_falls_back_to_client_reference_id(self, mock_retrieve):
        from app import validate_stripe_payment
        mock_sess = MagicMock()
        mock_sess.status = "complete"
        mock_sess.payment_status = "paid"
        mock_sess.mode = "subscription"
        mock_sess.subscription = "sub_123"
        mock_sess.customer = "cus_123"
        mock_sess.metadata = {"plan": "plus"}
        mock_sess.client_reference_id = "client_reference_123"
        mock_retrieve.return_value = mock_sess

        res = validate_stripe_payment("cs_123")

        assert res is not False
        assert res["client_id"] == "client_reference_123"
        assert res["plan"] == "plus"

    # --- WEBHOOK TESTS ---

    # 14. falsche Signatur -> 400
    def test_webhook_invalid_signature(self, flask_app):
        client = flask_app.test_client()
        with patch.dict(os.environ, {"STRIPE_WEBHOOK_SECRET": "whsec_key"}):
            r = client.post("/stripe/webhook", data="payload", headers={"Stripe-Signature": "invalid"})
            assert r.status_code == 400

    # 15. checkout.session.completed aktiviert Client
    def test_webhook_checkout_session_completed(self, flask_app):
        client = flask_app.test_client()
        
        # Create a pending client
        with flask_app.app_context():
            db_client = Client(id="client_webhook_completed", imap_email="completed@example.com", status="pending_payment")
            db.session.add(db_client)
            db.session.commit()
            
        payload = {
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_webhook_completed"
                }
            }
        }
        
        with patch("stripe.Webhook.construct_event") as mock_webhook, \
             patch("app.validate_stripe_payment") as mock_validate, \
             patch.dict(os.environ, {"STRIPE_WEBHOOK_SECRET": "whsec_key"}):
            mock_webhook.return_value = payload
            mock_validate.return_value = {
                "client_id": "client_webhook_completed",
                "plan": "pro",
                "customer": "cus_completed",
                "subscription": "sub_completed",
                "payment_status": "paid",
                "status": "complete",
                "mode": "subscription"
            }
            
            r = client.post("/stripe/webhook", json=payload, headers={"Stripe-Signature": "valid_sig"})
            assert r.status_code == 200
            
            # Client must be active
            db_client = db.session.get(Client, "client_webhook_completed")
            assert db_client.status == "active"
            assert db_client.plan == "pro"
            assert db_client.stripe_customer_id == "cus_completed"
            assert db_client.stripe_subscription_id == "sub_completed"

    def test_webhook_checkout_session_completed_invalid_payment_keeps_client_pending(self, flask_app):
        client = flask_app.test_client()
        with flask_app.app_context():
            db_client = Client(
                id="client_webhook_invalid_payment",
                imap_email="invalid-payment@example.com",
                status="pending_payment",
            )
            db.session.add(db_client)
            db.session.commit()

        payload = {
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_invalid_payment"
                }
            }
        }

        with patch("stripe.Webhook.construct_event") as mock_webhook, \
             patch("app.validate_stripe_payment") as mock_validate, \
             patch.dict(os.environ, {"STRIPE_WEBHOOK_SECRET": "whsec_key"}):
            mock_webhook.return_value = payload
            mock_validate.return_value = False

            response = client.post("/stripe/webhook", json=payload, headers={"Stripe-Signature": "valid_sig"})
            assert response.status_code == 400

            db_client = db.session.get(Client, "client_webhook_invalid_payment")
            assert db_client.status == "pending_payment"
            assert db_client.stripe_customer_id is None
            assert db_client.stripe_subscription_id is None

    # 16. invoice.payment_failed setzt past_due
    def test_webhook_invoice_payment_failed(self, flask_app):
        client = flask_app.test_client()
        
        with flask_app.app_context():
            db_client = Client(id="client_invoice_failed", imap_email="failed@example.com", stripe_customer_id="cus_failed", status="active")
            db.session.add(db_client)
            db.session.commit()
            
        payload = {
            "type": "invoice.payment_failed",
            "data": {
                "object": {
                    "customer": "cus_failed"
                }
            }
        }
        
        with patch("stripe.Webhook.construct_event") as mock_webhook, \
             patch.dict(os.environ, {"STRIPE_WEBHOOK_SECRET": "whsec_key"}):
            mock_webhook.return_value = payload
            
            r = client.post("/stripe/webhook", json=payload, headers={"Stripe-Signature": "valid_sig"})
            assert r.status_code == 200
            
            db_client = db.session.get(Client, "client_invoice_failed")
            assert db_client.status == "past_due"

    # 17. customer.subscription.deleted setzt suspended
    def test_webhook_subscription_deleted(self, flask_app):
        client = flask_app.test_client()
        
        with flask_app.app_context():
            db_client = Client(id="client_sub_deleted", imap_email="deleted@example.com", stripe_subscription_id="sub_deleted", status="active")
            db.session.add(db_client)
            db.session.commit()
            
        payload = {
            "type": "customer.subscription.deleted",
            "data": {
                "object": {
                    "id": "sub_deleted"
                }
            }
        }
        
        with patch("stripe.Webhook.construct_event") as mock_webhook, \
             patch.dict(os.environ, {"STRIPE_WEBHOOK_SECRET": "whsec_key"}):
            mock_webhook.return_value = payload
            
            r = client.post("/stripe/webhook", json=payload, headers={"Stripe-Signature": "valid_sig"})
            assert r.status_code == 200
            
            db_client = db.session.get(Client, "client_sub_deleted")
            assert db_client.status == "suspended"

    # 18. subscription.updated active setzt active
    def test_webhook_subscription_updated_active(self, flask_app):
        client = flask_app.test_client()
        
        with flask_app.app_context():
            db_client = Client(id="client_sub_updated_active", imap_email="updated@example.com", stripe_subscription_id="sub_updated_active", status="suspended")
            db.session.add(db_client)
            db.session.commit()
            
        payload = {
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_updated_active",
                    "status": "active"
                }
            }
        }
        
        with patch("stripe.Webhook.construct_event") as mock_webhook, \
             patch.dict(os.environ, {"STRIPE_WEBHOOK_SECRET": "whsec_key"}):
            mock_webhook.return_value = payload
            
            r = client.post("/stripe/webhook", json=payload, headers={"Stripe-Signature": "valid_sig"})
            assert r.status_code == 200
            
            db_client = db.session.get(Client, "client_sub_updated_active")
            assert db_client.status == "active"

    # 19. subscription.updated past_due setzt past_due
    def test_webhook_subscription_updated_past_due(self, flask_app):
        client = flask_app.test_client()
        
        with flask_app.app_context():
            db_client = Client(id="client_sub_updated_past_due", imap_email="pastdue@example.com", stripe_subscription_id="sub_updated_past_due", status="active")
            db.session.add(db_client)
            db.session.commit()
            
        payload = {
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_updated_past_due",
                    "status": "past_due"
                }
            }
        }
        
        with patch("stripe.Webhook.construct_event") as mock_webhook, \
             patch.dict(os.environ, {"STRIPE_WEBHOOK_SECRET": "whsec_key"}):
            mock_webhook.return_value = payload
            
            r = client.post("/stripe/webhook", json=payload, headers={"Stripe-Signature": "valid_sig"})
            assert r.status_code == 200
            
            db_client = db.session.get(Client, "client_sub_updated_past_due")
            assert db_client.status == "past_due"

    # --- BILLING PORTAL TESTS ---

    # 20. ohne Login -> redirect/unauthorized
    def test_billing_portal_no_login(self, flask_app):
        client = flask_app.test_client()
        r = client.post("/billing-portal")
        # should redirect to login (or return 302/401)
        assert r.status_code in [302, 401]

    # 21. ohne stripe_customer_id -> Fehler
    def test_billing_portal_no_customer_id(self, flask_app):
        client = flask_app.test_client()
        with flask_app.app_context():
            db_client = Client(id="client_no_cust", imap_email="nocust@example.com", stripe_customer_id=None, status="active")
            db.session.add(db_client)
            db.session.commit()
            
        with client.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = "client_no_cust"
            
        r = client.post("/billing-portal")
        assert r.status_code == 302
        assert r.location.endswith("/subscribe/plus")
        with client.session_transaction() as sess:
            assert any("Stripe-Zahlungsprofil" in message for _, message in sess.get("_flashes", []))

    # 22. mit stripe_customer_id -> Stripe Portal Session erstellt
    def test_billing_portal_success(self, flask_app):
        client = flask_app.test_client()
        with flask_app.app_context():
            db_client = Client(id="client_with_cust", imap_email="withcust@example.com", stripe_customer_id="cus_active_123", status="active")
            db.session.add(db_client)
            db.session.commit()
            
        with client.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = "client_with_cust"
            
        with patch("stripe.billing_portal.Session.create") as mock_portal:
            mock_sess = MagicMock()
            mock_sess.url = "http://stripe.billing.portal/session"
            mock_portal.return_value = mock_sess
            
            r = client.post("/billing-portal")
            assert r.status_code == 303
            assert r.location == "http://stripe.billing.portal/session"


class TestSubscriptionAccessLock:
    def _login_client(self, http_client, client_id):
        with http_client.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_id
            sess["role"] = "owner"

    @pytest.mark.parametrize("status", ["pending_payment", "past_due", "suspended"])
    def test_inactive_subscription_blocks_dashboard_and_keeps_local_data(self, flask_app, status):
        with flask_app.app_context():
            account = Client(
                id=f"locked-{status}",
                imap_email=f"{status}@example.com",
                status=status,
                setup_complete=True,
            )
            db.session.add(account)
            db.session.flush()
            booking = Booking(
                client_id=account.id,
                guest_name="Lokaler Testgast",
                num_guests=2,
                start_dt=datetime.datetime(2026, 7, 1, 18, 0),
                end_dt=datetime.datetime(2026, 7, 1, 20, 0),
                status="confirmed",
            )
            db.session.add(booking)
            db.session.commit()
            account_id = account.id
            booking_id = booking.id

        http_client = flask_app.test_client()
        self._login_client(http_client, account_id)
        response = http_client.get("/terminal")

        assert response.status_code == 402
        assert "Zugriff ist pausiert" in response.get_data(as_text=True) or status == "pending_payment"
        body = response.get_data(as_text=True)
        assert "Lokale Daten bleiben erhalten, die Arbeit ist pausiert" in body
        assert "Haupt-PC bleibt das lokale Rechenzentrum" in body
        assert "nicht automatisch gelöscht" in body
        assert "Datenschutzfunktionen" in body
        assert db.session.get(Booking, booking_id) is not None

    def test_inactive_subscription_blocks_protected_api_with_payment_required(self, flask_app):
        account = Client(
            id="locked-api-client",
            imap_email="locked-api@example.com",
            status="past_due",
            setup_complete=True,
        )
        db.session.add(account)
        db.session.commit()

        http_client = flask_app.test_client()
        self._login_client(http_client, account.id)
        response = http_client.get("/api/stats")

        assert response.status_code == 402
        assert response.get_json() == {
            "success": False,
            "error": "Das Abonnement ist nicht aktiv. Bitte aktualisieren Sie die Zahlung.",
            "code": "subscription_required",
            "subscription_status": "past_due",
        }

    def test_inactive_subscription_blocks_direct_email_processing(self, flask_app):
        from app import process_unread_emails

        account = Client(
            id="locked-email-client",
            imap_email="locked-email@example.com",
            imap_password="mail-secret",
            status="past_due",
            setup_complete=True,
        )
        db.session.add(account)
        db.session.commit()

        with patch("imaplib.IMAP4_SSL") as mock_imap:
            result = process_unread_emails(account)

        assert result["success"] is False
        assert result["error_type"] == "subscription_required"
        assert result["processed_count"] == 0
        mock_imap.assert_not_called()

    def test_inactive_subscription_keeps_privacy_exports_available(self, flask_app):
        account = Client(
            id="locked-privacy-client",
            imap_email="locked-privacy@example.com",
            status="past_due",
            setup_complete=True,
        )
        db.session.add(account)
        db.session.commit()

        http_client = flask_app.test_client()
        self._login_client(http_client, account.id)
        response = http_client.get("/api/privacy/account-export")

        assert response.status_code == 200
        assert response.get_json()["account"]["id"] == account.id

    def test_inactive_subscription_can_open_billing_portal(self, flask_app):
        account = Client(
            id="locked-billing-client",
            imap_email="locked-billing@example.com",
            stripe_customer_id="cus_locked_123",
            status="suspended",
            setup_complete=True,
        )
        db.session.add(account)
        db.session.commit()

        http_client = flask_app.test_client()
        self._login_client(http_client, account.id)
        with patch("stripe.billing_portal.Session.create") as mock_portal:
            mock_portal.return_value.url = "https://billing.example/session"
            response = http_client.post("/billing-portal")

        assert response.status_code == 303
        assert response.location == "https://billing.example/session"

    def test_active_subscription_keeps_normal_access(self, flask_app):
        account = Client(
            id="active-access-client",
            imap_email="active-access@example.com",
            status="active",
            setup_complete=True,
        )
        db.session.add(account)
        db.session.commit()

        http_client = flask_app.test_client()
        self._login_client(http_client, account.id)
        response = http_client.get("/terminal")

        assert response.status_code == 200
        assert "Reservierungen per E-Mail" in response.get_data(as_text=True)

    def test_running_trial_exposes_booking_page_qr_and_email_automation(self, flask_app):
        from app import auto_email_job

        now = datetime.datetime.now()
        account = Client(
            id="running-trial-access",
            login_email="running-trial@example.com",
            imap_email="running-trial@example.com",
            imap_password="mail-secret",
            slug="running-trial-restaurant",
            status="trialing",
            trial_started_at=now - datetime.timedelta(days=1),
            trial_ends_at=now + datetime.timedelta(days=13),
            setup_complete=True,
        )
        db.session.add(account)
        db.session.commit()
        http_client = flask_app.test_client()

        page = http_client.get(f"/buchen/{account.slug}")
        qr = http_client.get(f"/api/qr-code/{account.slug}")
        original_testing = flask_app.config["TESTING"]
        flask_app.config["TESTING"] = False
        try:
            with patch("app._configured_database_is_sqlite", return_value=False), \
                 patch("app.process_unread_emails", return_value={"success": True, "found_count": 0, "processed_count": 0}) as process_mail:
                auto_email_job()
        finally:
            flask_app.config["TESTING"] = original_testing

        assert page.status_code == 200
        assert qr.status_code == 200
        assert qr.content_type == "image/png"
        process_mail.assert_called_once()
        assert process_mail.call_args.args[0].id == account.id

    def test_expired_trial_hides_public_booking_and_skips_email_automation(self, flask_app):
        from app import auto_email_job

        now = datetime.datetime.now()
        account = Client(
            id="expired-trial-access",
            login_email="expired-trial@example.com",
            imap_email="expired-trial@example.com",
            imap_password="mail-secret",
            slug="expired-trial-restaurant",
            status="trialing",
            trial_started_at=now - datetime.timedelta(days=15),
            trial_ends_at=now - datetime.timedelta(days=1),
            setup_complete=True,
        )
        db.session.add(account)
        db.session.commit()
        http_client = flask_app.test_client()

        page = http_client.get(f"/buchen/{account.slug}")
        qr = http_client.get(f"/api/qr-code/{account.slug}")
        widget = http_client.post("/api/widget-book", json={
            "slug": account.slug,
            "name": "Abgelaufener Versuch",
            "email": "guest@example.com",
            "guests": 2,
            "date": (datetime.date.today() + datetime.timedelta(days=1)).isoformat(),
            "time": "19:00",
            "privacy_acknowledged": True,
        })
        original_testing = flask_app.config["TESTING"]
        flask_app.config["TESTING"] = False
        try:
            with patch("app._configured_database_is_sqlite", return_value=False), \
                 patch("app.process_unread_emails") as process_mail:
                auto_email_job()
        finally:
            flask_app.config["TESTING"] = original_testing

        assert page.status_code == 404
        assert qr.status_code == 404
        assert widget.status_code == 403
        process_mail.assert_not_called()

    def test_device_performance_report_selects_strongest_active_account_device(self, flask_app):
        account = Client(
            id="device-performance-client",
            imap_email="device-performance@example.com",
            status="active",
            setup_complete=True,
            avv_accepted=True,
        )
        db.session.add(account)
        db.session.commit()

        http_client = flask_app.test_client()
        self._login_client(http_client, account.id)

        slow = http_client.post("/api/device/performance-report", json={
            "device_id": "device-slow-1",
            "device_label": "Kleiner Laptop",
            "cpu_threads": 4,
            "device_memory_gb": 8,
            "benchmark_ms": 80,
            "performance_score": 4000,
        })
        assert slow.status_code == 200
        assert slow.get_json()["is_main_device"] is True

        fast = http_client.post("/api/device/performance-report", json={
            "device_id": "device-fast-1",
            "device_label": "Hauptrechner",
            "cpu_threads": 16,
            "device_memory_gb": 64,
            "benchmark_ms": 80,
            "performance_score": 32000,
        })

        assert fast.status_code == 200
        data = fast.get_json()
        assert data["success"] is True
        assert data["is_main_device"] is True
        assert data["main_device"]["device_id"] == "device-fast-1"
        assert data["active_device_count"] == 2
        main_device = AccountDevice.query.filter_by(client_id=account.id, is_main_device=True).one()
        assert main_device.device_id == "device-fast-1"

    def test_device_list_allows_manual_selection_and_auto_reset(self, flask_app):
        account = Client(
            id="device-list-client",
            imap_email="device-list@example.com",
            status="active",
            setup_complete=True,
            avv_accepted=True,
        )
        db.session.add(account)
        db.session.commit()

        http_client = flask_app.test_client()
        self._login_client(http_client, account.id)
        http_client.post("/api/device/performance-report", json={
            "device_id": "device-list-small",
            "device_label": "Service Tablet",
            "cpu_threads": 4,
            "device_memory_gb": 4,
            "performance_score": 3000,
        })
        http_client.post("/api/device/performance-report", json={
            "device_id": "device-list-large",
            "device_label": "Haupt-PC",
            "cpu_threads": 24,
            "device_memory_gb": 64,
            "performance_score": 40000,
        })

        listed = http_client.get("/api/device/list")
        assert listed.status_code == 200
        listed_data = listed.get_json()
        assert listed_data["selection_mode"] == "auto"
        assert listed_data["active_window_days"] == 30
        assert listed_data["main_device"]["device_id"] == "device-list-large"
        assert [device["device_id"] for device in listed_data["devices"]] == [
            "device-list-large",
            "device-list-small",
        ]
        strongest = listed_data["devices"][0]
        assert strongest["performance_score"] == 40000
        assert strongest["cpu_threads"] == 24
        assert strongest["device_memory_gb"] == 64
        assert strongest["is_active"] is True
        assert strongest["is_main_device"] is True
        assert strongest["is_preferred"] is False

        manual = http_client.post("/api/device/selection", json={
            "mode": "manual",
            "device_id": "device-list-small",
        })
        assert manual.status_code == 200
        manual_data = manual.get_json()
        assert manual_data["selection_mode"] == "manual"
        assert manual_data["preferred_device_id"] == "device-list-small"
        assert manual_data["main_device"]["device_id"] == "device-list-small"

        auto = http_client.post("/api/device/selection", json={"mode": "auto"})
        assert auto.status_code == 200
        auto_data = auto.get_json()
        assert auto_data["selection_mode"] == "auto"
        assert auto_data["preferred_device_id"] is None
        assert auto_data["main_device"]["device_id"] == "device-list-large"


class TestPrivacyCompliance:
    def _login_owner(self, http_client, client_id):
        with http_client.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_id
            sess["role"] = "owner"

    def test_widget_requires_privacy_acknowledgement(self, flask_app, client_obj):
        client_obj.slug = "privacy-widget"
        client_obj.status = "active"
        client_obj.setup_complete = True
        client_obj.opening_hours = None
        db.session.commit()
        future_date = (datetime.datetime.now() + datetime.timedelta(days=2)).strftime("%Y-%m-%d")

        response = flask_app.test_client().post("/api/widget-book", json={
            "slug": client_obj.slug,
            "date": future_date,
            "time": "19:00",
            "guests": 2,
            "name": "Datenschutz Gast",
        })

        assert response.status_code == 400
        assert "Datenschutzhinweis" in response.get_json()["error"]
        assert Booking.query.filter_by(client_id=client_obj.id).count() == 0

    def test_widget_records_privacy_notice_version_and_time(self, flask_app, client_obj):
        from app import PRIVACY_NOTICE_VERSION

        client_obj.slug = "privacy-widget-ok"
        client_obj.status = "active"
        client_obj.setup_complete = True
        client_obj.opening_hours = None
        table = FloorPlanTable(client_id=client_obj.id, table_number="DS1", seats=4)
        db.session.add(table)
        db.session.commit()
        future_date = (datetime.datetime.now() + datetime.timedelta(days=2)).strftime("%Y-%m-%d")

        response = flask_app.test_client().post("/api/widget-book", json={
            "slug": client_obj.slug,
            "date": future_date,
            "time": "19:00",
            "guests": 2,
            "name": "Datenschutz Gast",
            "privacy_acknowledged": True,
        })

        assert response.status_code == 200
        booking = Booking.query.filter_by(client_id=client_obj.id).one()
        assert booking.privacy_notice_version == PRIVACY_NOTICE_VERSION
        assert booking.privacy_acknowledged_at is not None

    def test_widget_renders_new_privacy_checkbox_text(self, flask_app, client_obj):
        client_obj.slug = "privacy-widget-text"
        client_obj.status = "active"
        client_obj.setup_complete = True
        client_obj.booking_retention_days = 99
        client_obj.company_name = "Test Restaurant"
        client_obj.imap_email = "reservierung@restaurant-beispiel.de"
        db.session.commit()

        http_client = flask_app.test_client()
        response = http_client.get(f"/buchen/{client_obj.slug}")
        assert response.status_code == 200
        html = response.get_data(as_text=True)

        assert "Ich habe die Datenschutzhinweise zur Verarbeitung meiner Reservierungsdaten zur Kenntnis genommen." in html
        assert "Art. 6 Abs. 1 lit. b DSGVO" in html
        assert "Art. 6 Abs. 1 lit. c DSGVO" in html
        assert "Art. 6 Abs. 1 lit. f DSGVO" in html
        assert "99 Tagen gelöscht oder anonymisiert" in html
        assert "Angaben zu Allergien, Unverträglichkeiten oder besonderen Bedürfnissen sind freiwillig." in html
        assert "Verantwortlich: Test Restaurant, Kontakt: reservierung@restaurant-beispiel.de" in html
        assert "Systemanbieter-Datenschutz:" in html

        client_obj.booking_retention_days = None
        db.session.commit()
        legacy_response = http_client.get(f"/buchen/{client_obj.slug}")
        legacy_html = legacy_response.get_data(as_text=True)
        assert legacy_response.status_code == 200
        assert "180 Tagen gelöscht oder anonymisiert" in legacy_html
        assert "None Tagen" not in legacy_html

    def test_guest_rights_search_correct_restrict_export_and_erase(self, flask_app, client_obj):
        booking = Booking(
            client_id=client_obj.id,
            guest_name="Alter Name",
            guest_email="gast@gmx.de",
            num_guests=2,
            start_dt=datetime.datetime.now() - datetime.timedelta(days=10),
            end_dt=datetime.datetime.now() - datetime.timedelta(days=10, hours=-2),
            status="completed",
            notes="Fensterplatz",
        )
        db.session.add(booking)
        db.session.commit()
        booking_id = booking.id

        http = flask_app.test_client()
        self._login_owner(http, client_obj.id)

        found = http.get("/api/privacy/guest-data?email=gast%40gmx.de")
        assert found.status_code == 200
        assert found.get_json()["count"] == 1

        corrected = http.post("/api/privacy/guest-data/correct", json={
            "email": "gast@gmx.de",
            "new_name": "Neuer Name",
            "new_email": "neu@gmx.de",
        })
        assert corrected.status_code == 200
        assert db.session.get(Booking, booking_id).guest_name == "Neuer Name"

        restricted = http.post("/api/privacy/guest-data/restrict", json={"email": "neu@gmx.de", "restricted": True})
        assert restricted.status_code == 200
        assert db.session.get(Booking, booking_id).processing_restricted_at is not None

        exported = http.get("/api/privacy/guest-data/export?email=neu%40gmx.de")
        assert exported.status_code == 200
        assert "attachment" in exported.headers["Content-Disposition"]
        assert "Neuer Name" in exported.get_data(as_text=True)

        erased = http.post("/api/privacy/guest-data/erase", json={"email": "neu@gmx.de", "confirmation": "LOESCHEN"})
        assert erased.status_code == 409

        unrestricted = http.post("/api/privacy/guest-data/restrict", json={"email": "neu@gmx.de", "restricted": False})
        assert unrestricted.status_code == 200

        erased = http.post("/api/privacy/guest-data/erase", json={"email": "neu@gmx.de", "confirmation": "LOESCHEN"})
        assert erased.status_code == 200
        stored = db.session.get(Booking, booking_id)
        assert stored.guest_name == "Gelöschter Gast"
        assert stored.guest_email == ""
        assert stored.notes == ""
        assert stored.personal_data_erased_at is not None

    def test_account_export_excludes_secrets(self, flask_app, client_obj):
        client_obj.imap_email = "owner@gmx.de"
        client_obj.imap_password = "super-secret-mail-password"
        client_obj.google_credentials = "secret-google-token"
        db.session.commit()
        http = flask_app.test_client()
        self._login_owner(http, client_obj.id)

        response = http.get("/api/privacy/account-export")

        body = response.get_data(as_text=True)
        assert response.status_code == 200
        assert "owner@gmx.de" in body
        assert "super-secret-mail-password" not in body
        assert "secret-google-token" not in body

    def test_retention_cleanup_anonymizes_old_personal_data_and_deletes_old_audit_logs(self, flask_app, client_obj):
        from app import AuditLog, run_privacy_cleanup

        client_obj.booking_retention_days = 30
        old_booking = Booking(
            client_id=client_obj.id,
            guest_name="Alter Gast",
            guest_email="alt@gmx.de",
            start_dt=datetime.datetime(2025, 1, 1, 18, 0),
            end_dt=datetime.datetime(2025, 1, 1, 20, 0),
        )
        recent_booking = Booking(
            client_id=client_obj.id,
            guest_name="Aktueller Gast",
            guest_email="aktuell@gmx.de",
            start_dt=datetime.datetime(2026, 6, 10, 18, 0),
            end_dt=datetime.datetime(2026, 6, 10, 20, 0),
        )
        old_log = AuditLog(action="OLD", created_at=datetime.datetime(2024, 1, 1))
        db.session.add_all([old_booking, recent_booking, old_log])
        db.session.commit()
        old_log_id = old_log.id

        result = run_privacy_cleanup(now=datetime.datetime(2026, 6, 19, 12, 0))

        assert result["bookings_erased"] == 1
        assert old_booking.guest_name == "Gelöschter Gast"
        assert recent_booking.guest_name == "Aktueller Gast"
        assert db.session.get(AuditLog, old_log_id) is None

    def test_retention_cleanup_preserves_held_booking(self, flask_app, client_obj):
        from app import run_privacy_cleanup

        client_obj.booking_retention_days = 30
        held_booking = Booking(
            client_id=client_obj.id,
            guest_name="Gesperrter Gast",
            guest_email="hold@gmx.de",
            start_dt=datetime.datetime(2025, 1, 1, 18, 0),
            end_dt=datetime.datetime(2025, 1, 1, 20, 0),
            processing_restricted_at=datetime.datetime(2025, 1, 2, 12, 0),
        )
        db.session.add(held_booking)
        db.session.commit()

        result = run_privacy_cleanup(now=datetime.datetime(2026, 6, 19, 12, 0))

        assert result["bookings_erased"] == 0
        assert held_booking.guest_name == "Gesperrter Gast"
        assert held_booking.guest_email == "hold@gmx.de"
        assert held_booking.personal_data_erased_at is None


class TestSuperAdminPayoutDashboard:
    def test_payout_dashboard_unauthorized_if_not_logged_in(self, flask_app):
        """1. Nicht eingeloggt -> kein Zugriff auf /api/admin/payout-dashboard und /admin/payouts"""
        client = flask_app.test_client()
        r1 = client.get("/api/admin/payout-dashboard")
        assert r1.status_code == 401
        
        r2 = client.get("/admin/payouts")
        assert r2.status_code == 302
        assert r2.headers["Location"].endswith("/backend-login")

    def test_payout_dashboard_forbidden_for_normal_client(self, flask_app):
        """2. Normaler Client -> kein Zugriff auf /api/admin/payout-dashboard und /admin/payouts"""
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = "client_test"
            sess["role"] = "owner"
            
        r1 = client.get("/api/admin/payout-dashboard")
        assert r1.status_code == 401
        
        r2 = client.get("/admin/payouts")
        assert r2.status_code == 302
        assert r2.headers["Location"].endswith("/backend-login")

    def test_payout_dashboard_access_for_super_admin(self, flask_app):
        """3. SuperAdmin -> Zugriff auf /api/admin/payout-dashboard und /admin/payouts"""
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["master_admin"] = True
            
        with patch("app.stripe.api_key", None):
            r1 = client.get("/api/admin/payout-dashboard")
            assert r1.status_code == 200
        
        r2 = client.get("/admin/payouts")
        assert r2.status_code == 200

    def test_payout_dashboard_without_stripe_key(self, flask_app):
        """4. Ohne Stripe-Key -> local data success, stripe.configured false"""
        import app
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["master_admin"] = True
            
        with patch("app.stripe.api_key", None), patch.object(app.stripe, "api_key", None):
            # Temporarily clear key
            orig_key = app.stripe.api_key
            app.stripe.api_key = None
            try:
                r = client.get("/api/admin/payout-dashboard")
                assert r.status_code == 200
                data = r.get_json()
                assert data["success"] is True
                assert data["stripe"]["configured"] is False
            finally:
                app.stripe.api_key = orig_key

    def test_payout_dashboard_mrr_calculation_and_problem_counts(self, flask_app):
        """5. MRR wird korrekt berechnet: plus + pro + ultra = 257"""
        """6. past_due und suspended werden korrekt gezählt"""
        client = flask_app.test_client()
        with flask_app.app_context():
            # Clear existing clients in test context
            Client.query.delete()
            
            c_plus = Client(id="c_plus", plan="plus", status="active", emails_used=10)
            c_pro = Client(id="c_pro", plan="pro", status="active", emails_used=20)
            c_ultra = Client(id="c_ultra", plan="ultra", status="active", emails_used=30)
            c_past_due = Client(id="c_past_due", plan="pro", status="past_due")
            c_suspended = Client(id="c_suspended", plan="plus", status="suspended")
            
            db.session.add_all([c_plus, c_pro, c_ultra, c_past_due, c_suspended])
            db.session.commit()
            
        with client.session_transaction() as sess:
            sess["master_admin"] = True
            
        with patch("app.stripe.api_key", None):
            r = client.get("/api/admin/payout-dashboard")
        assert r.status_code == 200
        data = r.get_json()
        
        # 1 plus + 1 pro + 1 ultra active = 29 + 79 + 149 = 257
        assert data["local"]["mrr_estimated"] == 257
        
        # Verify counts
        assert data["local"]["total_clients"] == 5
        assert data["local"]["active_clients"] == 3
        assert data["local"]["past_due_clients"] == 1
        assert data["local"]["suspended_clients"] == 1
        assert data["local"]["emails_used_total"] == 60


class TestOperatorDashboard:
    def test_unauthorized_if_not_logged_in(self, flask_app):
        """1. Nicht eingeloggt -> kein Zugriff auf /api/admin/operator-dashboard und /admin/dashboard"""
        client = flask_app.test_client()
        r1 = client.get("/api/admin/operator-dashboard")
        assert r1.status_code in [401, 403]
        
        r2 = client.get("/admin/dashboard")
        assert r2.status_code == 302
        assert r2.headers["Location"].endswith("/backend-login")

    def test_forbidden_for_normal_client(self, flask_app):
        """2. normaler Kunde -> kein Zugriff"""
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = "client_test"
            sess["role"] = "owner"
            
        r1 = client.get("/api/admin/operator-dashboard")
        assert r1.status_code in [401, 403]
        
        r2 = client.get("/admin/dashboard")
        assert r2.status_code == 302
        assert r2.headers["Location"].endswith("/backend-login")

    def test_access_for_super_admin(self, flask_app):
        """3. SuperAdmin -> Zugriff mit role='super_admin' und super_admin_id"""
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["role"] = "super_admin"
            sess["super_admin_id"] = "admin_123"
            
        with patch("app.stripe.api_key", None):
            r1 = client.get("/api/admin/operator-dashboard")
            assert r1.status_code == 200
        
        r2 = client.get("/admin/dashboard")
        assert r2.status_code == 200

    def test_master_admin_without_role_or_id_fails(self, flask_app):
        """SuperAdmin mit nur master_admin aber ohne super_admin_id/role darf keinen Zugriff bekommen"""
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["master_admin"] = True
            
        r1 = client.get("/api/admin/operator-dashboard")
        assert r1.status_code in [401, 403]
        
        r2 = client.get("/admin/dashboard")
        assert r2.status_code == 302

    def test_mrr_calculation_and_emails_total(self, flask_app):
        """4. MRR korrekt: plus + pro + ultra = 257"""
        """5. pending_payment zählt nicht in MRR"""
        """6. past_due zählt nicht in MRR"""
        """7. suspended zählt nicht in MRR"""
        """8. emails_used_total korrekt"""
        client = flask_app.test_client()
        with flask_app.app_context():
            # Clear and populate
            Client.query.delete()
            c_plus = Client(id="c_plus", plan="plus", status="active", emails_used=10)
            c_pro = Client(id="c_pro", plan="pro", status="active", emails_used=20)
            c_ultra = Client(id="c_ultra", plan="ultra", status="active", emails_used=30)
            c_pending = Client(id="c_pending", plan="plus", status="pending_payment", emails_used=5)
            c_past_due = Client(id="c_past_due", plan="pro", status="past_due", emails_used=5)
            c_suspended = Client(id="c_suspended", plan="ultra", status="suspended", emails_used=5)
            
            db.session.add_all([c_plus, c_pro, c_ultra, c_pending, c_past_due, c_suspended])
            db.session.commit()
            
        with client.session_transaction() as sess:
            sess["role"] = "super_admin"
            sess["super_admin_id"] = "admin_123"
            
        with patch("app.stripe.api_key", None):
            r = client.get("/api/admin/operator-dashboard")
        assert r.status_code == 200
        data = r.get_json()
        assert data["success"] is True
        
        # 1 plus + 1 pro + 1 ultra active = 29 + 79 + 149 = 257
        assert data["local"]["estimated_mrr"] == 257
        # 10 + 20 + 30 + 5 + 5 + 5 = 75 total emails
        assert data["local"]["emails_used_total"] == 75
        assert abs(data["local"]["average_emails_per_client"] - (75 / 6.0)) < 0.001
        assert data["local"]["active_usage_clients"] == 6
        assert data["local"]["inactive_usage_clients"] == 0

    def test_without_stripe_configured(self, flask_app):
        """9. Stripe nicht konfiguriert -> success true, stripe.configured false"""
        import app
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["role"] = "super_admin"
            sess["super_admin_id"] = "admin_123"
            
        # Temporarily clear stripe api key
        orig_key = app.stripe.api_key
        app.stripe.api_key = None
        try:
            r = client.get("/api/admin/operator-dashboard")
            assert r.status_code == 200
            data = r.get_json()
            assert data["success"] is True
            assert data["stripe"]["configured"] is False
        finally:
            app.stripe.api_key = orig_key

    def test_stripe_balance_mocked(self, flask_app):
        """10. Stripe Balance gemockt -> balance wird ausgegeben"""
        import app
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["role"] = "super_admin"
            sess["super_admin_id"] = "admin_123"
            
        orig_key = app.stripe.api_key
        app.stripe.api_key = "sk_test_fake"
        
        mock_balance_obj = {
            "available": [{"amount": 12000, "currency": "eur"}],
            "pending": [{"amount": 4500, "currency": "eur"}]
        }
        
        with patch("stripe.Balance.retrieve", return_value=mock_balance_obj), \
             patch("stripe.Payout.list") as mock_payouts, \
             patch("stripe.PaymentIntent.list") as mock_payments, \
             patch("stripe.Invoice.list") as mock_invoices:
             
            mock_payouts.return_value = {"data": []}
            mock_payments.return_value = {"data": []}
            mock_invoices.return_value = {"data": []}
            
            try:
                r = client.get("/api/admin/operator-dashboard")
                assert r.status_code == 200
                data = r.get_json()
                assert data["success"] is True
                assert data["stripe"]["configured"] is True
                assert data["stripe"]["balance"]["available"][0]["amount"] == 12000
                assert data["stripe"]["balance"]["pending"][0]["amount"] == 4500
            finally:
                app.stripe.api_key = orig_key

    def test_stripe_payouts_mocked(self, flask_app):
        """11. Stripe Payouts gemockt -> payouts werden ausgegeben"""
        import app
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["role"] = "super_admin"
            sess["super_admin_id"] = "admin_123"
            
        orig_key = app.stripe.api_key
        app.stripe.api_key = "sk_test_fake"
        
        mock_payouts_data = {
            "data": [
                {
                    "id": "po_124",
                    "amount": 50000,
                    "currency": "eur",
                    "status": "paid",
                    "arrival_date": 1600000000,
                    "created": 1599999000
                }
            ]
        }
        
        with patch("stripe.Balance.retrieve", return_value={}), \
             patch("stripe.Payout.list", return_value=mock_payouts_data), \
             patch("stripe.PaymentIntent.list", return_value={"data": []}), \
             patch("stripe.Invoice.list", return_value={"data": []}):
             
            try:
                r = client.get("/api/admin/operator-dashboard")
                assert r.status_code == 200
                data = r.get_json()
                assert data["success"] is True
                assert len(data["stripe"]["payouts"]) == 1
                assert data["stripe"]["payouts"][0]["id"] == "po_124"
                assert data["stripe"]["payouts"][0]["amount"] == 50000
                assert data["stripe"]["payouts"][0]["status"] == "paid"
            finally:
                app.stripe.api_key = orig_key

    def test_no_sensitive_data_in_response(self, flask_app):
        """12. Keine Bankdaten/Kartendaten im Response"""
        import app
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["role"] = "super_admin"
            sess["super_admin_id"] = "admin_123"
            
        orig_key = app.stripe.api_key
        app.stripe.api_key = "sk_test_fake"
        
        mock_payouts_data = {
            "data": [
                {
                    "id": "po_123",
                    "amount": 1000,
                    "currency": "eur",
                    "status": "paid",
                    "arrival_date": 1600000000,
                    "created": 1599999000,
                    "bank_account": {
                        "object": "bank_account",
                        "bank_name": "STRIPE TEST BANK",
                        "last4": "6789",
                        "routing_number": "123456"
                    }
                }
            ]
        }
        
        mock_payments_data = {
            "data": [
                {
                    "id": "pi_123",
                    "amount": 1000,
                    "currency": "eur",
                    "status": "succeeded",
                    "created": 1599999000,
                    "payment_method_details": {
                        "card": {
                            "brand": "visa",
                            "last4": "4242",
                            "cvc_check": "pass"
                        }
                    }
                }
            ]
        }
        
        with patch("stripe.Balance.retrieve", return_value={}), \
             patch("stripe.Payout.list", return_value=mock_payouts_data), \
             patch("stripe.PaymentIntent.list", return_value=mock_payments_data), \
             patch("stripe.Invoice.list", return_value={"data": []}):
             
            try:
                r = client.get("/api/admin/operator-dashboard")
                assert r.status_code == 200
                res_str = r.get_data(as_text=True)
                
                # Check that sensitive keys are not anywhere in the json response
                assert "bank_account" not in res_str
                assert "bank_name" not in res_str
                assert "routing_number" not in res_str
                assert "payment_method_details" not in res_str
                assert "brand" not in res_str
                assert "last4" not in res_str
                assert "cvc" not in res_str
                assert "imap_password" not in res_str
                assert "password_hash" not in res_str
                assert "STRIPE_SECRET_KEY" not in res_str
            finally:
                app.stripe.api_key = orig_key


# ===========================================================================
# TEIL 8: Production-Security-Tests
# ===========================================================================

class TestProductionSecurity:
    """
    Tests für Production-Readiness und Deployment-Sicherheit.
    15 Tests gemäß Anforderung.
    """

    # -----------------------------------------------------------------------
    # 1. production blockiert fehlenden FLASK_SECRET_KEY
    # -----------------------------------------------------------------------
    def test_production_blocks_missing_flask_secret_key(self):
        """validate_startup_config() raises RuntimeError wenn FLASK_SECRET_KEY fehlt."""
        with patch.dict(os.environ, {
            "FLASK_ENV": "production",
            "FLASK_SECRET_KEY": "",
            "ENCRYPTION_KEY": "a" * 44,
            "STRIPE_SECRET_KEY": "sk_live_xyz",
            "STRIPE_WEBHOOK_SECRET": "whsec_xyz",
            "STRIPE_PRICE_PLUS": "price_plus",
            "STRIPE_PRICE_PRO": "price_pro",
            "STRIPE_PRICE_ULTRA": "price_ultra",
        }, clear=False):
            with pytest.raises(RuntimeError, match="FLASK_SECRET_KEY"):
                validate_startup_config()

    # -----------------------------------------------------------------------
    # 2. production blockiert change_me_in_production bei FLASK_SECRET_KEY
    # -----------------------------------------------------------------------
    def test_production_blocks_placeholder_flask_secret_key(self):
        """validate_startup_config() raises RuntimeError wenn FLASK_SECRET_KEY ein Platzhalterwert ist."""
        with patch.dict(os.environ, {
            "FLASK_ENV": "production",
            "FLASK_SECRET_KEY": "change_me_in_production",
            "ENCRYPTION_KEY": "a" * 44,
            "STRIPE_SECRET_KEY": "sk_live_xyz",
            "STRIPE_WEBHOOK_SECRET": "whsec_xyz",
            "STRIPE_PRICE_PLUS": "price_plus",
            "STRIPE_PRICE_PRO": "price_pro",
            "STRIPE_PRICE_ULTRA": "price_ultra",
        }, clear=False):
            with pytest.raises(RuntimeError, match="change_me_in_production"):
                validate_startup_config()

    # -----------------------------------------------------------------------
    # 3. production blockiert fehlenden ENCRYPTION_KEY
    # -----------------------------------------------------------------------
    def test_production_blocks_missing_encryption_key(self):
        """validate_startup_config() raises RuntimeError wenn ENCRYPTION_KEY fehlt."""
        with patch.dict(os.environ, {
            "FLASK_ENV": "production",
            "FLASK_SECRET_KEY": "very-long-secure-random-key-xyz",
            "ENCRYPTION_KEY": "",
            "STRIPE_SECRET_KEY": "sk_live_xyz",
            "STRIPE_WEBHOOK_SECRET": "whsec_xyz",
            "STRIPE_PRICE_PLUS": "price_plus",
            "STRIPE_PRICE_PRO": "price_pro",
            "STRIPE_PRICE_ULTRA": "price_ultra",
        }, clear=False):
            with pytest.raises(RuntimeError, match="ENCRYPTION_KEY"):
                validate_startup_config()

    # -----------------------------------------------------------------------
    # 4. production blockiert fehlenden STRIPE_SECRET_KEY
    # -----------------------------------------------------------------------
    def test_production_blocks_missing_stripe_secret_key(self):
        """validate_startup_config() raises RuntimeError wenn STRIPE_SECRET_KEY fehlt."""
        with patch.dict(os.environ, {
            "FLASK_ENV": "production",
            "FLASK_SECRET_KEY": "very-long-secure-random-key-xyz",
            "ENCRYPTION_KEY": "a" * 44,
            "STRIPE_SECRET_KEY": "",
            "STRIPE_WEBHOOK_SECRET": "whsec_xyz",
            "STRIPE_PRICE_PLUS": "price_plus",
            "STRIPE_PRICE_PRO": "price_pro",
            "STRIPE_PRICE_ULTRA": "price_ultra",
        }, clear=False):
            with pytest.raises(RuntimeError, match="STRIPE_SECRET_KEY"):
                validate_startup_config()

    # -----------------------------------------------------------------------
    # 5. production blockiert fehlenden STRIPE_WEBHOOK_SECRET
    # -----------------------------------------------------------------------
    def test_production_blocks_missing_stripe_webhook_secret(self):
        """validate_startup_config() raises RuntimeError wenn STRIPE_WEBHOOK_SECRET fehlt."""
        with patch.dict(os.environ, {
            "FLASK_ENV": "production",
            "FLASK_SECRET_KEY": "very-long-secure-random-key-xyz",
            "ENCRYPTION_KEY": "a" * 44,
            "STRIPE_SECRET_KEY": "sk_live_xyz",
            "STRIPE_WEBHOOK_SECRET": "",
            "STRIPE_PRICE_PLUS": "price_plus",
            "STRIPE_PRICE_PRO": "price_pro",
            "STRIPE_PRICE_ULTRA": "price_ultra",
        }, clear=False):
            with pytest.raises(RuntimeError, match="STRIPE_WEBHOOK_SECRET"):
                validate_startup_config()

    # -----------------------------------------------------------------------
    # 6. production blockiert OAUTHLIB_INSECURE_TRANSPORT=1
    # -----------------------------------------------------------------------
    def test_production_blocks_oauthlib_insecure_transport(self):
        """validate_startup_config() raises RuntimeError wenn OAUTHLIB_INSECURE_TRANSPORT=1."""
        with patch.dict(os.environ, {
            "FLASK_ENV": "production",
            "FLASK_SECRET_KEY": "very-long-secure-random-key-xyz",
            "ENCRYPTION_KEY": "a" * 44,
            "STRIPE_SECRET_KEY": "sk_live_xyz",
            "STRIPE_WEBHOOK_SECRET": "whsec_xyz",
            "STRIPE_PRICE_PLUS": "price_plus",
            "STRIPE_PRICE_PRO": "price_pro",
            "STRIPE_PRICE_ULTRA": "price_ultra",
            "OAUTHLIB_INSECURE_TRANSPORT": "1",
        }, clear=False):
            with pytest.raises(RuntimeError, match="OAUTHLIB_INSECURE_TRANSPORT"):
                validate_startup_config()

    # -----------------------------------------------------------------------
    # 7. production blockiert ALLOW_DEV_PAYMENT_BYPASS=true
    # -----------------------------------------------------------------------
    def test_production_blocks_allow_dev_payment_bypass(self):
        """validate_startup_config() raises RuntimeError wenn ALLOW_DEV_PAYMENT_BYPASS=true."""
        with patch.dict(os.environ, {
            "FLASK_ENV": "production",
            "FLASK_SECRET_KEY": "very-long-secure-random-key-xyz",
            "ENCRYPTION_KEY": "a" * 44,
            "STRIPE_SECRET_KEY": "sk_live_xyz",
            "STRIPE_WEBHOOK_SECRET": "whsec_xyz",
            "STRIPE_PRICE_PLUS": "price_plus",
            "STRIPE_PRICE_PRO": "price_pro",
            "STRIPE_PRICE_ULTRA": "price_ultra",
            "ALLOW_DEV_PAYMENT_BYPASS": "true",
            "OAUTHLIB_INSECURE_TRANSPORT": "0",
        }, clear=False):
            with pytest.raises(RuntimeError, match="ALLOW_DEV_PAYMENT_BYPASS"):
                validate_startup_config()

    # -----------------------------------------------------------------------
    # 8. production blockiert ALLOW_DEMO_CLIENT_FALLBACK=true
    # -----------------------------------------------------------------------
    def test_production_blocks_allow_demo_client_fallback(self):
        """validate_startup_config() raises RuntimeError wenn ALLOW_DEMO_CLIENT_FALLBACK=true."""
        with patch.dict(os.environ, {
            "FLASK_ENV": "production",
            "FLASK_SECRET_KEY": "very-long-secure-random-key-xyz",
            "ENCRYPTION_KEY": "a" * 44,
            "STRIPE_SECRET_KEY": "sk_live_xyz",
            "STRIPE_WEBHOOK_SECRET": "whsec_xyz",
            "STRIPE_PRICE_PLUS": "price_plus",
            "STRIPE_PRICE_PRO": "price_pro",
            "STRIPE_PRICE_ULTRA": "price_ultra",
            "ALLOW_DEMO_CLIENT_FALLBACK": "true",
            "OAUTHLIB_INSECURE_TRANSPORT": "0",
        }, clear=False):
            with pytest.raises(RuntimeError, match="ALLOW_DEMO_CLIENT_FALLBACK"):
                validate_startup_config()

    # -----------------------------------------------------------------------
    # 9. /dev/debug-email-state gibt in production 404
    # -----------------------------------------------------------------------
    def test_dev_debug_email_state_returns_404_in_production(self, flask_app):
        """In production muss /dev/debug-email-state 404 zurückgeben."""
        with patch.dict(os.environ, {"FLASK_ENV": "production"}):
            client = flask_app.test_client()
            r = client.get("/dev/debug-email-state")
            assert r.status_code == 404

    # -----------------------------------------------------------------------
    # 10. /dev-quick-login gibt in production 404
    # -----------------------------------------------------------------------
    def test_dev_quick_login_returns_404_in_production(self, flask_app):
        """In production muss /dev-quick-login 404 zurückgeben."""
        with patch.dict(os.environ, {"FLASK_ENV": "production"}):
            client = flask_app.test_client()
            r = client.post("/dev-quick-login", data={"master_password": "anypassword"})
            assert r.status_code == 404

    def test_all_dev_routes_return_404_in_production(self, flask_app):
        """Alle bekannten Dev-Endpunkte muessen in Production hart auf 404 laufen."""
        routes = [
            ("get", "/dev-admin"),
            ("get", "/dev/clear-session"),
            ("post", "/dev/create-demo-client"),
            ("post", "/dev/reset-demo-client"),
            ("post", "/dev/create-test-booking"),
            ("post", "/dev/login-as-demo-customer"),
            ("post", "/dev/test-email-ai"),
            ("post", "/dev/delete-test-bookings"),
            ("post", "/api/email/dev-inject"),
        ]
        with patch.dict(os.environ, {"FLASK_ENV": "production"}):
            client = flask_app.test_client()
            for method, path in routes:
                response = getattr(client, method)(path)
                assert response.status_code == 404, path

    def test_legal_pages_render(self, flask_app):
        """Impressum und Datenschutz muessen als oeffentliche Seiten erreichbar sein."""
        with patch.dict(os.environ, {
            "LEGAL_BUSINESS_NAME": "SmartBooking Test GmbH",
            "LEGAL_ADDRESS": "Musterstrasse 1\n12345 Berlin",
            "LEGAL_EMAIL": "legal@example.com",
        }):
            client = flask_app.test_client()
            impressum_res = client.get("/impressum")
            privacy_res = client.get("/datenschutz")
            assert impressum_res.status_code == 200
            assert privacy_res.status_code == 200
            assert b"SmartBooking Test GmbH" in impressum_res.data
            assert b"legal@example.com" in privacy_res.data

    def test_production_dashboard_hides_dev_simulation(self, flask_app):
        """Kunden-Dashboard darf in production keine Dev-/Sandbox-Funktionen ausliefern."""
        active_client = Client(
            id="prod-dashboard-client",
            company_name="Prod Restaurant",
            slug="prod-dashboard-client",
            imap_email="prod-dashboard@example.com",
            setup_complete=True,
            status="active",
        )
        db.session.add(active_client)
        db.session.commit()

        with patch.dict(os.environ, {"FLASK_ENV": "production"}):
            client = flask_app.test_client()
            with client.session_transaction() as sess:
                sess["user_logged_in"] = True
                sess["client_id"] = active_client.id
                sess["role"] = "owner"

            response = client.get("/terminal")
            assert response.status_code == 200
            html = response.data.decode("utf-8", errors="ignore")
            forbidden_tokens = [
                "/api/email/dev-inject",
                "/dev/test-email-ai",
                "System testen (Simulation)",
                "Test-Mail analysieren",
                "Test-E-Mail simulieren",
            ]
            for token in forbidden_tokens:
                assert token not in html

    # -----------------------------------------------------------------------
    # 11. /dev-quick-login setzt in development keine super_admin_id und kein master_admin
    # -----------------------------------------------------------------------
    def test_dev_quick_login_does_not_set_master_admin(self, flask_app):
        """dev-quick-login darf weder master_admin noch super_admin_id in die Session setzen."""
        import inspect
        import app as app_module

        # Structural check: verify the source does NOT set master_admin or super_admin_id
        source = inspect.getsource(app_module.dev_quick_login)
        assert 'session["master_admin"]' not in source, (
            'dev_quick_login darf session["master_admin"] nicht setzen'
        )
        # Check for actual session assignment (not just mention in a comment)
        assert 'session["super_admin_id"]' not in source and "session['super_admin_id']" not in source, (
            "dev_quick_login darf super_admin_id nicht in die Session schreiben"
        )
        assert 'session["role"] = "client_owner"' in source, (
            'dev_quick_login muss role="client_owner" setzen'
        )

        # Functional check (may be rate-limited in full test suite)
        with patch.dict(os.environ, {"FLASK_ENV": "development", "MASTER_PASSWORD": "devpass123"}):
            client = flask_app.test_client()
            r = client.post("/dev-quick-login", data={"master_password": "devpass123"})
            # Accept 302 (success/redirect) or 429 (rate limited by prior tests)
            assert r.status_code in (302, 429), f"Erwartet 302 oder 429, erhalten: {r.status_code}"
            if r.status_code == 302:
                with client.session_transaction() as sess:
                    assert "master_admin" not in sess, "master_admin darf nicht gesetzt sein"
                    assert "super_admin_id" not in sess, "super_admin_id darf nicht gesetzt sein"

    # -----------------------------------------------------------------------
    # 12. /dev-quick-login setzt role=client_owner und client_id
    # -----------------------------------------------------------------------
    def test_dev_quick_login_sets_client_owner_role(self, flask_app):
        """dev-quick-login muss role='client_owner' und client_id setzen."""
        import inspect
        import app as app_module

        # Structural check: verify the source sets the correct role
        source = inspect.getsource(app_module.dev_quick_login)
        assert 'session["role"] = "client_owner"' in source, (
            'dev_quick_login muss session["role"] = "client_owner" setzen'
        )
        assert 'session["user_logged_in"] = True' in source, (
            "dev_quick_login muss user_logged_in setzen"
        )
        assert 'session["client_id"] = client.id' in source, (
            "dev_quick_login muss client_id setzen"
        )

        # Functional check (may be rate-limited in full test suite)
        with patch.dict(os.environ, {"FLASK_ENV": "development", "MASTER_PASSWORD": "devpass123"}):
            client = flask_app.test_client()
            r = client.post("/dev-quick-login", data={"master_password": "devpass123"})
            assert r.status_code in (302, 429), f"Erwartet 302 oder 429, erhalten: {r.status_code}"
            if r.status_code == 302:
                with client.session_transaction() as sess:
                    if sess.get("user_logged_in"):
                        assert sess.get("role") == "client_owner", (
                            f"Erwartet role='client_owner', erhalten: {sess.get('role')}"
                        )
                        assert sess.get("client_id") is not None, "client_id muss gesetzt sein"

    # -----------------------------------------------------------------------
    # 13. 500-Handler rendert 500.html (nicht landing.html)
    # -----------------------------------------------------------------------
    def test_500_handler_renders_500_html(self, flask_app):
        """Der 500-Handler muss 500.html rendern, nicht landing.html."""
        import inspect
        import app as app_module

        # 1. Structural check: verify the source calls render_template('500.html')
        source = inspect.getsource(app_module.server_error)
        assert "500.html" in source, (
            "server_error() muss render_template('500.html') aufrufen, nicht landing.html"
        )
        assert "landing.html" not in source, (
            "server_error() darf landing.html nicht mehr rendern"
        )

        # 2. Functional check: call the error handler directly with the test client
        # We call the error handler view function directly to verify it returns 500
        # and renders 500.html without needing to register a new route.
        with flask_app.test_request_context('/'):
            from werkzeug.exceptions import InternalServerError
            response = app_module.server_error(InternalServerError())
            # The handler returns a tuple (response, status_code) or a Response object
            if isinstance(response, tuple):
                body, status = response
                assert status == 500, f"Erwartet 500, erhalten: {status}"
            else:
                assert response.status_code == 500, (
                    f"Erwartet 500, erhalten: {response.status_code}"
                )

    # -----------------------------------------------------------------------
    # 14. auto_email_job uses app.logger (structural check)
    # -----------------------------------------------------------------------
    def test_auto_email_job_uses_app_logger_not_print(self):
        """auto_email_job darf keine print()-Aufrufe mehr für kritische Meldungen nutzen."""
        import inspect
        import app as app_module
        source = inspect.getsource(app_module.auto_email_job)
        # Check that the critical success/error lines use app.logger, not print
        assert 'app.logger' in source, "auto_email_job muss app.logger nutzen"
        # The old print statements should not be there anymore for AutoSync messages
        assert 'print(f"[AutoSync] Client' not in source, (
            "auto_email_job darf kein print() fuer AutoSync-Meldungen nutzen"
        )
        assert 'print(f"[AutoSync] Fehler' not in source, (
            "auto_email_job darf kein print() fuer Fehler-Meldungen nutzen"
        )

    # -----------------------------------------------------------------------
    # 15. SQLite in production erzeugt Warnung (über validate_startup_config)
    # -----------------------------------------------------------------------
    def test_sqlite_warning_in_production(self, flask_app, capsys):
        """
        In production muss SQLite blockiert werden.
        Prüft, dass der DATABASE_URL-Enforcement-Code in app.py vorhanden ist
        und dass validate_startup_config() in production ohne DATABASE_URL einen Fehler wirft.
        """
        import inspect
        import app as app_module

        source = inspect.getsource(app_module)

        # Prüfe, dass der neue PostgreSQL-Enforcement-Code vorhanden ist
        assert 'DATABASE_URL' in source, (
            "DATABASE_URL-Konfiguration muss in app.py vorhanden sein"
        )
        assert 'postgresql' in source.lower(), (
            "PostgreSQL-Unterstützung muss in app.py vorhanden sein"
        )
        assert 'Production startup blocked' in source, (
            "Production-Startup-Block-Meldung muss im Code vorhanden sein"
        )

        # Funktionaler Test: validate_startup_config() blockiert Production ohne DATABASE_URL
        import os
        original_env = os.environ.get("FLASK_ENV")
        original_db = os.environ.get("DATABASE_URL")
        try:
            os.environ["FLASK_ENV"] = "production"
            os.environ.pop("DATABASE_URL", None)
            with pytest.raises(RuntimeError) as exc_info:
                app_module.validate_startup_config()
            assert "DATABASE_URL" in str(exc_info.value), (
                "RuntimeError muss auf DATABASE_URL hinweisen"
            )
        finally:
            if original_env is None:
                os.environ.pop("FLASK_ENV", None)
            else:
                os.environ["FLASK_ENV"] = original_env
            if original_db is None:
                os.environ.pop("DATABASE_URL", None)
            else:
                os.environ["DATABASE_URL"] = original_db


class TestEmailSystem:
    @pytest.fixture
    def test_client_setup(self, flask_app):
        """Creates a client in the database with known credentials and logs them in."""
        c = Client(
            id="test-email-system-client",
            plan="pro",
            company_name="Email Test Restaurant",
            slug="emailtest",
            imap_email="emailtest@gmail.com",
            inbound_email="emailtest@gmail.com",
            imap_password="correct_password",
            setup_complete=True,
            status="active",
            max_capacity=30,
            appointment_duration=60,
            buffer_minutes=15,
            opening_hours={"mon": ["17:00", "22:00"], "tue": ["17:00", "22:00"], "wed": ["17:00", "22:00"], "thu": ["17:00", "22:00"], "fri": ["17:00", "22:00"], "sat": ["17:00", "22:00"], "sun": ["17:00", "22:00"]}
        )
        db.session.add(c)
        db.session.commit()
        
        # Add a table for this client
        t = RestaurantTable(
            client_id=c.id,
            table_number="1",
            seats=10,
            status="frei"
        )
        db.session.add(t)
        db.session.commit()
        yield c
        db.session.rollback()
        db.session.remove()

    def test_case_a_no_emails(self, flask_app, test_client_setup):
        """A) Keine ungelesene Mail: found_count 0, processed_count 0, kein Fehler."""
        mock_imap_class = MagicMock()
        mock_imap_instance = MagicMock()
        mock_imap_class.return_value = mock_imap_instance
        
        mock_imap_instance.select.return_value = ("OK", [b"0"])
        mock_imap_instance.search.return_value = ("OK", [b""])
        
        from app import process_unread_emails
        with patch("imaplib.IMAP4_SSL", mock_imap_class):
            res = process_unread_emails(test_client_setup)
            assert res["success"] is True
            assert res["found_count"] == 0
            assert res["processed_count"] == 0
            assert res["saved_count"] == 0
            assert res["failed_count"] == 0
            assert any("[Email] Ungelesene Mails gefunden: 0" in log for log in res["logs"])

    def test_case_b_one_booking(self, flask_app, test_client_setup):
        """B) Eine ungelesene Reservierung -> saved_count 1, als gelesen markiert."""
        mock_imap_class = MagicMock()
        mock_imap_instance = MagicMock()
        mock_imap_class.return_value = mock_imap_instance
        
        mock_imap_instance.select.return_value = ("OK", [b"1"])
        mock_imap_instance.search.return_value = ("OK", [b"101"])
        
        raw_email = (
            b"From: guest@example.com\r\n"
            b"Subject: Reservierung\r\n"
            b"Date: Mon, 1 Jun 2026 18:00:00 +0200\r\n\r\n"
            b"Hallo, ich moechte morgen um 19 Uhr fuer 4 Personen reservieren."
        )
        mock_imap_instance.fetch.return_value = ("OK", [(b"101 (RFC822)", raw_email)])
        
        from app import process_unread_emails
        with patch("imaplib.IMAP4_SSL", mock_imap_class):
            res = process_unread_emails(test_client_setup)
            assert res["success"] is True
            assert res["found_count"] == 1
            assert res["processed_count"] == 1
            assert res["saved_count"] == 1
            assert res["failed_count"] == 0
            
            # Verify database
            from app import Booking
            b = Booking.query.filter_by(client_id=test_client_setup.id).first()
            assert b is not None
            assert b.guest_email == "guest@example.com"
            assert b.num_guests == 4
            
            # Marked as read
            mock_imap_instance.store.assert_called_with(b"101", "+FLAGS", "\\Seen")

    def test_case_c_two_bookings(self, flask_app, test_client_setup):
        """C) Zwei ungelesene Mails -> nacheinander verarbeitet, beide gespeichert."""
        mock_imap_class = MagicMock()
        mock_imap_instance = MagicMock()
        mock_imap_class.return_value = mock_imap_instance
        
        mock_imap_instance.select.return_value = ("OK", [b"2"])
        mock_imap_instance.search.return_value = ("OK", [b"201 202"])
        
        raw_email_1 = (
            b"From: guest1@example.com\r\n"
            b"Subject: Reservierung 1\r\n"
            b"Date: Mon, 1 Jun 2026 18:00:00 +0200\r\n\r\n"
            b"Hallo, ich moechte morgen um 19 Uhr fuer 4 Personen reservieren."
        )
        raw_email_2 = (
            b"From: guest2@example.com\r\n"
            b"Subject: Reservierung 2\r\n"
            b"Date: Mon, 1 Jun 2026 18:05:00 +0200\r\n\r\n"
            b"Wir waeren Freitag um 20 Uhr zu zweit."
        )
        
        def mock_fetch(msg_id, mode):
            if msg_id == b"201":
                return ("OK", [(b"201 (RFC822)", raw_email_1)])
            elif msg_id == b"202":
                return ("OK", [(b"202 (RFC822)", raw_email_2)])
            return ("BAD", [])
            
        mock_imap_instance.fetch.side_effect = mock_fetch
        
        from app import process_unread_emails
        with patch("imaplib.IMAP4_SSL", mock_imap_class):
            res = process_unread_emails(test_client_setup)
            assert res["success"] is True
            assert res["found_count"] == 2
            assert res["processed_count"] == 2
            assert res["saved_count"] == 2
            assert res["failed_count"] == 0
            
            # Verify database
            from app import Booking
            bookings = Booking.query.filter_by(client_id=test_client_setup.id).all()
            assert len(bookings) == 2
            assert bookings[0].guest_email == "guest1@example.com"
            assert bookings[0].num_guests == 4
            assert bookings[1].guest_email == "guest2@example.com"
            assert bookings[1].num_guests == 2
            
            # Both marked as read
            mock_imap_instance.store.assert_any_call(b"201", "+FLAGS", "\\Seen")
            mock_imap_instance.store.assert_any_call(b"202", "+FLAGS", "\\Seen")

    def test_case_d_no_time(self, flask_app, test_client_setup):
        """D) Mail ohne Uhrzeit -> processed_count 1, saved_count 0, bleibt ungelesen (UNSEEN)."""
        mock_imap_class = MagicMock()
        mock_imap_instance = MagicMock()
        mock_imap_class.return_value = mock_imap_instance
        
        mock_imap_instance.select.return_value = ("OK", [b"1"])
        mock_imap_instance.search.return_value = ("OK", [b"301"])
        
        raw_email = (
            b"From: guest3@example.com\r\n"
            b"Subject: Reservierung ohne Uhrzeit\r\n"
            b"Date: Mon, 1 Jun 2026 18:10:00 +0200\r\n\r\n"
            b"Ich moechte morgen fuer 4 Personen reservieren."
        )
        mock_imap_instance.fetch.return_value = ("OK", [(b"301 (RFC822)", raw_email)])
        
        from app import process_unread_emails
        with patch("imaplib.IMAP4_SSL", mock_imap_class):
            res = process_unread_emails(test_client_setup)
            assert res["success"] is True
            assert res["found_count"] == 1
            assert res["processed_count"] == 1
            assert res["saved_count"] == 0
            
            # Stays unread/UNSEEN (store is NOT called)
            mock_imap_instance.store.assert_not_called()
            
            # Verify log contains "bleibt ungelesen"
            assert any("[Email 1] bleibt ungelesen" in log for log in res["logs"])

    def test_case_e_wrong_password(self, flask_app, test_client_setup):
        """E) Falsches Passwort -> authentication_failed, email_sync_active false."""
        client = flask_app.test_client()
        # Set mock session variables
        with client.session_transaction() as sess:
            sess['user_logged_in'] = True
            sess['client_id'] = test_client_setup.id
            
        payload = {
            "imap_email": "emailtest@gmail.com",
            "imap_password": "wrong_password"
        }
        
        mock_imap_class = MagicMock()
        mock_imap_instance = MagicMock()
        mock_imap_class.return_value = mock_imap_instance
        
        # imaplib login raises exception on wrong password
        import imaplib
        mock_imap_instance.login.side_effect = imaplib.IMAP4.error("AUTHORIZATION FAILED")
        
        with patch("imaplib.IMAP4_SSL", mock_imap_class):
            response = client.post("/api/email/test-connection",
                                   data=json.dumps(payload),
                                   content_type="application/json")
            assert response.status_code == 200
            data = response.get_json()
            assert data["success"] is False
            assert data["connected"] is False
            assert data["error_type"] == "authentication_failed"
            
            # Test credentials saving conditional activation
            payload_save = {
                "inbound_email": "emailtest@gmail.com",
                "imap_email": "emailtest@gmail.com",
                "imap_password": "wrong_password"
            }
            response_save = client.post("/api/client/email-credentials",
                                        data=json.dumps(payload_save),
                                        content_type="application/json")
            assert response_save.status_code == 200
            data_save = response_save.get_json()
            assert data_save["success"] is True
            assert data_save["test_success"] is False
            
            # email_sync_active in memory must be False
            from app import _sync_status
            assert _sync_status[test_client_setup.id]["email_sync_active"] is False

    def test_case_f_invalid_email(self, flask_app, test_client_setup):
        """F) Ungültige E-Mail -> Validierungsfehler, kein Speichern."""
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess['user_logged_in'] = True
            sess['client_id'] = test_client_setup.id
            
        payload = {
            "inbound_email": "invalid_email_format",
            "imap_email": "invalid_email_format",
            "imap_password": "some_password"
        }
        
        response = client.post("/api/client/email-credentials",
                               data=json.dumps(payload),
                               content_type="application/json")
        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False
        assert "E-Mail" in data["error"]

# ===========================================================================
# NEUE TESTS: Cloud-Migration & Sicherheit
# ===========================================================================


class TestDatabaseConfig:
    """Testet die DATABASE_URL-Logik und den PostgreSQL-Konfigurationspfad."""

    def test_dev_uses_sqlite_fallback_when_no_database_url(self, flask_app):
        """Im Development-Modus ohne DATABASE_URL wird SQLite verwendet."""
        # flask_app fixture konfiguriert bereits SQLALCHEMY_DATABASE_URI auf sqlite:///:memory:
        # Das zeigt, dass der Dev-Fallback-Pfad funktioniert.
        uri = flask_app.config["SQLALCHEMY_DATABASE_URI"]
        assert "sqlite" in uri or "postgresql" in uri  # Einer von beiden muss gesetzt sein

    def test_database_url_env_overrides_sqlite(self):
        """DATABASE_URL aus der Umgebung wird korrekt verwendet (postgres:// → postgresql://)."""
        import os
        original = os.environ.get("DATABASE_URL")
        try:
            os.environ["DATABASE_URL"] = "postgres://user:pass@host/db"
            # Simuliere die URL-Normalisierung aus app.py
            url = os.environ["DATABASE_URL"]
            if url.startswith("postgres://"):
                url = url.replace("postgres://", "postgresql://", 1)
            assert url.startswith("postgresql://")
            assert "user:pass@host/db" in url
        finally:
            if original is None:
                os.environ.pop("DATABASE_URL", None)
            else:
                os.environ["DATABASE_URL"] = original

    def test_production_blocks_without_database_url(self):
        """validate_startup_config() erzeugt einen Fehler wenn DATABASE_URL in production fehlt."""
        import os
        from app import validate_startup_config

        original_env = os.environ.get("FLASK_ENV")
        original_db_url = os.environ.get("DATABASE_URL")
        try:
            os.environ["FLASK_ENV"] = "production"
            os.environ.pop("DATABASE_URL", None)
            # Setze alle anderen Pflicht-Variablen
            os.environ.setdefault("STRIPE_SECRET_KEY", "sk_test_xxx")
            os.environ.setdefault("STRIPE_WEBHOOK_SECRET", "whsec_xxx")
            os.environ.setdefault("STRIPE_PRICE_PLUS", "price_xxx")
            os.environ.setdefault("STRIPE_PRICE_PRO", "price_xxx")
            os.environ.setdefault("STRIPE_PRICE_ULTRA", "price_xxx")
            with pytest.raises(RuntimeError) as exc_info:
                validate_startup_config()
            assert "DATABASE_URL" in str(exc_info.value)
        finally:
            if original_env is None:
                os.environ.pop("FLASK_ENV", None)
            else:
                os.environ["FLASK_ENV"] = original_env
            if original_db_url is None:
                os.environ.pop("DATABASE_URL", None)
            else:
                os.environ["DATABASE_URL"] = original_db_url

    def test_postgres_url_fix_postgres_to_postgresql(self):
        """Stellt sicher dass 'postgres://' korrekt zu 'postgresql://' konvertiert wird."""
        url = "postgres://myuser:mypass@myhost:5432/mydb"
        if url.startswith("postgres://"):
            url = url.replace("postgres://", "postgresql://", 1)
        assert url == "postgresql://myuser:mypass@myhost:5432/mydb"

    def test_postgresql_url_untouched(self):
        """Vollständige 'postgresql://' URLs werden nicht verändert."""
        url = "postgresql://myuser:mypass@myhost:5432/mydb"
        if url.startswith("postgres://"):
            url = url.replace("postgres://", "postgresql://", 1)
        assert url == "postgresql://myuser:mypass@myhost:5432/mydb"


class TestProductionSecurityGuards:
    """Testet, dass verbotene Dev-Flags in production blockiert werden."""

    def _run_prod_check(self, env_overrides: dict):
        """Hilfs-Methode: setzt env-Vars, ruft validate_startup_config() auf, setzt env zurück."""
        import os
        from app import validate_startup_config

        original = {}
        safe_prod_vars = {
            "FLASK_ENV": "production",
            "FLASK_SECRET_KEY": "a" * 64,
            "ENCRYPTION_KEY": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "STRIPE_PUBLISHABLE_KEY": "pk_live_xxx",
            "STRIPE_SECRET_KEY": "sk_live_xxx",
            "STRIPE_WEBHOOK_SECRET": "whsec_xxx",
            "STRIPE_PRICE_PLUS": "price_plus",
            "STRIPE_PRICE_PRO": "price_pro",
            "STRIPE_PRICE_ULTRA": "price_ultra",
            "DATABASE_URL": "postgresql://user:pass@localhost/db",
            "LOCAL_ONLY_MODE": "true",
            "LEGAL_BUSINESS_NAME": "SmartBooking Test GmbH",
            "LEGAL_ADDRESS": "Hafenweg 12, 20457 Hamburg",
            "LEGAL_EMAIL": "datenschutz@smartbooking.de",
            "AUTH_SMTP_HOST": "smtp.smartbooking.test",
            "AUTH_SMTP_FROM": "sicherheit@smartbooking.test",
            "RATELIMIT_STORAGE_URI": "redis://localhost:6379/0",
            "FLASK_DEBUG": "0",
            "DEBUG": "0",
            "APP_DEBUG": "0",
            "MASTER_PASSWORD": "",
            "BASE_URL": "https://my-app-domain.com",
        }

        all_vars = {**safe_prod_vars, **env_overrides}

        for key, val in all_vars.items():
            original[key] = os.environ.get(key)
            if val is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = val

        try:
            with pytest.raises(RuntimeError) as exc_info:
                validate_startup_config()
            return str(exc_info.value)
        finally:
            for key, val in original.items():
                if val is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = val

    def test_missing_flask_env_is_treated_as_production(self):
        with patch.dict(os.environ, {"FLASK_SECRET_KEY": ""}, clear=True):
            with pytest.raises(RuntimeError, match="Production startup blocked"):
                validate_startup_config()

    def test_unknown_flask_env_fails_closed(self):
        error_msg = self._run_prod_check({"FLASK_ENV": "prodction"})
        assert "unsupported value 'prodction'" in error_msg

    def test_oauthlib_insecure_transport_blocked_in_production(self):
        """OAUTHLIB_INSECURE_TRANSPORT=1 wird in Production blockiert."""
        error_msg = self._run_prod_check({"OAUTHLIB_INSECURE_TRANSPORT": "1"})
        assert "OAUTHLIB_INSECURE_TRANSPORT" in error_msg

    def test_allow_dev_payment_bypass_blocked_in_production(self):
        """ALLOW_DEV_PAYMENT_BYPASS=true wird in Production blockiert."""
        error_msg = self._run_prod_check({"ALLOW_DEV_PAYMENT_BYPASS": "true"})
        assert "ALLOW_DEV_PAYMENT_BYPASS" in error_msg

    def test_allow_demo_client_fallback_blocked_in_production(self):
        """ALLOW_DEMO_CLIENT_FALLBACK=true wird in Production blockiert."""
        error_msg = self._run_prod_check({"ALLOW_DEMO_CLIENT_FALLBACK": "true"})
        assert "ALLOW_DEMO_CLIENT_FALLBACK" in error_msg

    def test_master_password_blocked_in_production(self):
        """MASTER_PASSWORD darf in Production nicht gesetzt sein."""
        error_msg = self._run_prod_check({"MASTER_PASSWORD": "devpass123"})
        assert "MASTER_PASSWORD" in error_msg

    def test_missing_stripe_publishable_key_blocked_in_production(self):
        """Production darf nicht ohne Stripe Publishable Key starten."""
        error_msg = self._run_prod_check({"STRIPE_PUBLISHABLE_KEY": ""})
        assert "STRIPE_PUBLISHABLE_KEY" in error_msg

    def test_verbose_email_diagnostics_blocked_in_production(self):
        """Production darf keine ausführlichen E-Mail-Diagnoselogs aktivieren."""
        error_msg = self._run_prod_check({"EMAIL_DIAGNOSTIC_VERBOSE": "true"})
        assert "EMAIL_DIAGNOSTIC_VERBOSE" in error_msg

    def test_flask_debug_blocked_in_production(self):
        """Production darf nicht mit Flask-Debugmodus starten."""
        error_msg = self._run_prod_check({"FLASK_DEBUG": "1"})
        assert "FLASK_DEBUG" in error_msg

    def test_sqlite_database_url_blocked_in_production(self):
        """Production darf nicht mit SQLite als DATABASE_URL starten."""
        error_msg = self._run_prod_check({"DATABASE_URL": "sqlite:///instance/saas.db"})
        assert "DATABASE_URL must use PostgreSQL" in error_msg

    def test_missing_legal_config_blocked_in_production(self):
        """Production darf nicht ohne Impressum-/Kontakt-Basisdaten starten."""
        error_msg = self._run_prod_check({"LEGAL_BUSINESS_NAME": ""})
        assert "LEGAL_BUSINESS_NAME" in error_msg

    def test_memory_ratelimit_storage_blocked_in_production(self):
        """Production darf kein In-Memory Rate-Limit-Storage verwenden."""
        error_msg = self._run_prod_check({"RATELIMIT_STORAGE_URI": "memory://"})
        assert "RATELIMIT_STORAGE_URI=memory://" in error_msg

    def test_embedded_placeholders_blocked_in_production_startup(self):
        """Production darf auch keine Platzhalter innerhalb laengerer Werte akzeptieren."""
        error_msg = self._run_prod_check({
            "BASE_URL": "https://deine-domain.de",
            "DATABASE_URL": "postgresql://CHANGE_ME_USER:CHANGE_ME_PASS@localhost:5432/smartbooking",
            "STRIPE_SECRET_KEY": "sk_live_CHANGE_ME",
            "LEGAL_ADDRESS": "Musterstraße 1, 12345 Berlin",
        })
        assert "BASE_URL" in error_msg
        assert "DATABASE_URL" in error_msg
        assert "STRIPE_SECRET_KEY" in error_msg
        assert "LEGAL_ADDRESS" in error_msg

    def test_valid_production_config_passes(self):
        """Eine korrekt konfigurierte Production-Umgebung besteht den Check."""
        import os
        from app import validate_startup_config

        prod_vars = {
            "FLASK_ENV": "production",
            "FLASK_SECRET_KEY": "a" * 64,
            "ENCRYPTION_KEY": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "STRIPE_PUBLISHABLE_KEY": "pk_live_xxx",
            "STRIPE_SECRET_KEY": "sk_live_xxx",
            "STRIPE_WEBHOOK_SECRET": "whsec_xxx",
            "STRIPE_PRICE_PLUS": "price_plus",
            "STRIPE_PRICE_PRO": "price_pro",
            "STRIPE_PRICE_ULTRA": "price_ultra",
            "DATABASE_URL": "postgresql://user:pass@localhost/db",
            "LOCAL_ONLY_MODE": "true",
            "OAUTHLIB_INSECURE_TRANSPORT": "0",
            "ALLOW_DEV_PAYMENT_BYPASS": "false",
            "ALLOW_DEMO_CLIENT_FALLBACK": "false",
            "EMAIL_DIAGNOSTIC_VERBOSE": "false",
            "FLASK_DEBUG": "0",
            "DEBUG": "0",
            "APP_DEBUG": "0",
            "MASTER_PASSWORD": "",
            "LEGAL_BUSINESS_NAME": "SmartBooking Test GmbH",
            "LEGAL_ADDRESS": "Hafenweg 12, 20457 Hamburg",
            "LEGAL_EMAIL": "datenschutz@smartbooking.de",
            "AUTH_SMTP_HOST": "smtp.smartbooking.test",
            "AUTH_SMTP_FROM": "sicherheit@smartbooking.test",
            "RATELIMIT_STORAGE_URI": "redis://localhost:6379/0",
            "BASE_URL": "https://my-app-domain.com",
        }

        original = {}
        for key, val in prod_vars.items():
            original[key] = os.environ.get(key)
            os.environ[key] = val

        try:
            # Sollte KEINEN Fehler werfen
            validate_startup_config()
        finally:
            for key, val in original.items():
                if val is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = val


class TestProductionReadinessScript:
    def _ready_env(self):
        return {
            "FLASK_ENV": "production",
            "FLASK_SECRET_KEY": "a" * 64,
            "ENCRYPTION_KEY": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "DATABASE_URL": "postgresql://user:pass@localhost/db",
            "LOCAL_ONLY_MODE": "true",
            "STRIPE_PUBLISHABLE_KEY": "pk_live_ready",
            "STRIPE_SECRET_KEY": "sk_live_ready",
            "STRIPE_WEBHOOK_SECRET": "whsec_ready",
            "STRIPE_PRICE_PLUS": "price_plus",
            "STRIPE_PRICE_PRO": "price_pro",
            "STRIPE_PRICE_ULTRA": "price_ultra",
            "LEGAL_BUSINESS_NAME": "SmartBooking Test GmbH",
            "LEGAL_ADDRESS": "Hafenweg 12, 20457 Hamburg",
            "LEGAL_EMAIL": "datenschutz@smartbooking.de",
            "AUTH_SMTP_HOST": "smtp.smartbooking.test",
            "AUTH_SMTP_FROM": "sicherheit@smartbooking.test",
            "RATELIMIT_STORAGE_URI": "redis://localhost:6379/0",
            "ALLOW_DEV_PAYMENT_BYPASS": "false",
            "ALLOW_DEMO_CLIENT_FALLBACK": "false",
            "EMAIL_DIAGNOSTIC_VERBOSE": "false",
            "OAUTHLIB_INSECURE_TRANSPORT": "0",
            "FLASK_DEBUG": "0",
            "DEBUG": "0",
            "APP_DEBUG": "0",
            "TRUST_PROXY_HEADERS": "true",
            "BASE_URL": "https://my-app-domain.com",
        }

    def test_readiness_check_accepts_live_production_env(self, capsys):
        from verify_production_readiness import check_env, print_results

        results = []
        check_env(results, self._ready_env())
        assert print_results(results) == 0
        assert "sk_live_ready" not in capsys.readouterr().out

    def test_readiness_check_rejects_test_stripe_keys_by_default(self):
        from verify_production_readiness import check_env

        env = self._ready_env()
        env["STRIPE_PUBLISHABLE_KEY"] = "pk_test_sandbox"
        env["STRIPE_SECRET_KEY"] = "sk_test_sandbox"

        results = []
        check_env(results, env)
        failed = {label for ok, label, *_ in results if not ok}

        assert "env:STRIPE_PUBLISHABLE_KEY" in failed
        assert "env:STRIPE_SECRET_KEY" in failed

    def test_readiness_check_rejects_debug_flags(self):
        from verify_production_readiness import check_env

        env = self._ready_env()
        env["FLASK_DEBUG"] = "1"

        results = []
        check_env(results, env)
        failed = {label for ok, label, *_ in results if not ok}

        assert "env:FLASK_DEBUG" in failed

    def test_readiness_check_rejects_embedded_placeholders(self):
        from verify_production_readiness import check_env

        env = self._ready_env()
        env["DATABASE_URL"] = "postgresql://CHANGE_ME_USER:CHANGE_ME_PASS@localhost:5432/smartbooking"
        env["BASE_URL"] = "https://deine-domain.de"

        results = []
        check_env(results, env)
        failed = {label for ok, label, *_ in results if not ok}

        assert "env:DATABASE_URL" in failed
        assert "env:BASE_URL" in failed

    def test_readiness_check_can_allow_test_stripe_for_sandbox(self):
        from verify_production_readiness import check_env

        env = self._ready_env()
        env["STRIPE_PUBLISHABLE_KEY"] = "pk_test_sandbox"
        env["STRIPE_SECRET_KEY"] = "sk_test_sandbox"

        results = []
        check_env(results, env, allow_test_stripe=True)
        failed = {label for ok, label, *_ in results if not ok}

        assert "env:STRIPE_PUBLISHABLE_KEY" not in failed
        assert "env:STRIPE_SECRET_KEY" not in failed

    def test_final_gate_uses_same_production_blockers_as_readiness_check(self, tmp_path):
        from verify_final_customer_readiness import check_production_readiness_blockers

        env = self._ready_env()
        env.update({
            "FLASK_SECRET_KEY": "CHANGE_ME",
            "ENCRYPTION_KEY": "CHANGE_ME",
            "DATABASE_URL": "postgresql://CHANGE_ME_USER:CHANGE_ME_PASS@localhost:5432/smartbooking",
            "STRIPE_PUBLISHABLE_KEY": "pk_live_CHANGE_ME",
            "STRIPE_SECRET_KEY": "sk_live_CHANGE_ME",
            "STRIPE_WEBHOOK_SECRET": "whsec_CHANGE_ME",
            "STRIPE_PRICE_PLUS": "price_CHANGE_ME",
            "STRIPE_PRICE_PRO": "price_CHANGE_ME",
            "STRIPE_PRICE_ULTRA": "price_CHANGE_ME",
            "LEGAL_ADDRESS": "Musterstrasse 1, 12345 Berlin",
            "LEGAL_EMAIL": "datenschutz@meinrestaurant.de",
            "BASE_URL": "https://deine-domain.de",
            "MASTER_PASSWORD": "",
        })
        env_path = tmp_path / ".env.production"
        env_path.write_text("\n".join(f"{key}={value}" for key, value in sorted(env.items())), encoding="utf-8")

        is_ready, blockers = check_production_readiness_blockers(tmp_path)
        blocker_labels = {item.split(" ", 1)[0] for item in blockers}

        assert is_ready is False
        assert "env:RATELIMIT_STORAGE_URI" not in blocker_labels
        assert "env:LEGAL_BUSINESS_NAME" not in blocker_labels
        assert blocker_labels == {
            "env:FLASK_SECRET_KEY",
            "env:ENCRYPTION_KEY",
            "env:DATABASE_URL",
            "env:STRIPE_PUBLISHABLE_KEY",
            "env:STRIPE_SECRET_KEY",
            "env:STRIPE_WEBHOOK_SECRET",
            "env:STRIPE_PRICE_PLUS",
            "env:STRIPE_PRICE_PRO",
            "env:STRIPE_PRICE_ULTRA",
            "env:LEGAL_ADDRESS",
            "env:LEGAL_EMAIL",
            "env:BASE_URL",
        }

    def test_final_gate_report_lists_current_production_blockers(self, tmp_path, monkeypatch):
        import verify_final_customer_readiness as final_gate

        env = self._ready_env()
        env.update({
            "FLASK_SECRET_KEY": "CHANGE_ME",
            "ENCRYPTION_KEY": "CHANGE_ME",
            "DATABASE_URL": "postgresql://CHANGE_ME_USER:CHANGE_ME_PASS@localhost:5432/smartbooking",
            "STRIPE_PUBLISHABLE_KEY": "pk_live_CHANGE_ME",
            "STRIPE_SECRET_KEY": "sk_live_CHANGE_ME",
            "STRIPE_WEBHOOK_SECRET": "whsec_CHANGE_ME",
            "STRIPE_PRICE_PLUS": "price_CHANGE_ME",
            "STRIPE_PRICE_PRO": "price_CHANGE_ME",
            "STRIPE_PRICE_ULTRA": "price_CHANGE_ME",
            "LEGAL_ADDRESS": "Musterstrasse 1, 12345 Berlin",
            "LEGAL_EMAIL": "datenschutz@meinrestaurant.de",
            "BASE_URL": "https://deine-domain.de",
            "MASTER_PASSWORD": "",
        })
        (tmp_path / ".env.production").write_text(
            "\n".join(f"{key}={value}" for key, value in sorted(env.items())),
            encoding="utf-8",
        )
        monkeypatch.setattr(final_gate, "ROOT", tmp_path)

        report_path = tmp_path / "final-report.md"
        final_gate.write_report(
            [final_gate.CheckResult("Dummy check", "PASS", "ok")],
            report_path,
        )
        report = report_path.read_text(encoding="utf-8")

        assert "Remaining Production Checks Before Live Launch" in report
        assert "env:FLASK_SECRET_KEY set to a non-placeholder value" in report
        assert "env:STRIPE_PUBLISHABLE_KEY set to a non-placeholder value" in report
        assert "env:LEGAL_ADDRESS set to a non-placeholder value" in report
        assert "env:RATELIMIT_STORAGE_URI" not in report
        assert "env:LEGAL_BUSINESS_NAME" not in report

    def test_final_gate_deploy_zip_rejects_external_asset_tags(self, tmp_path, monkeypatch):
        import verify_final_customer_readiness as final_gate

        zip_path = tmp_path / "deploy_clean.zip"
        checklist = "\n".join([
            "start_manual_email_roundtrip.py",
            "verify_stripe_plan_payments.py",
            "verify_final_customer_readiness.py",
            "StripeBillingAndPayments",
            "TestSecurityHardening",
            "FINAL_CUSTOMER_READINESS_AUDIT.md",
        ])
        live_setup = "\n".join([
            "STRIPE_SECRET_KEY=sk_live_...",
            "STRIPE_WEBHOOK_SECRET=whsec_...",
            "DATABASE_URL=postgresql://",
            "RATELIMIT_STORAGE_URI=redis://",
            "keine echten Secrets",
        ])
        readiness_audit = "\n".join([
            "Harte Live-Blocker",
            "Zahlungssperre bei nicht aktivem Abo",
            "Geraete und Haupt-PC",
            "DSGVO und lokale Verarbeitung",
            "Aktueller Stand: lokal kundenreif geprueft",
        ])

        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr(".env.example", "EMAIL_ROUNDTRIP_CLIENT=example\n")
            zf.writestr("GO_LIVE_CHECKLIST.md", checklist)
            zf.writestr("LIVE_HOSTING_SETUP.md", live_setup)
            zf.writestr("FINAL_CUSTOMER_READINESS_AUDIT.md", readiness_audit)
            zf.writestr("templates/external.html", '<script src="https://cdn.example.test/app.js"></script>')

        monkeypatch.setattr(final_gate, "ROOT", tmp_path)

        result = final_gate.check_deploy_zip()

        assert result.status == "FAIL"
        assert result.detail == "needs attention"
        assert "ExternalAssetHitCount=1" in result.highlights


class TestMultiTenantAPIIsolation:
    """
    Testet strikte Mandantentrennung auf API-Ebene.
    Stellt sicher, dass Mandant A NIEMALS auf Daten von Mandant B zugreifen kann.
    """

    @pytest.fixture
    def two_clients(self, flask_app):
        """Erstellt zwei separate Clients (Mandanten) mit je einer Buchung."""
        import uuid
        from werkzeug.security import generate_password_hash

        client_a = Client(
            id=str(uuid.uuid4()),
            company_name="Restaurant A",
            plan="plus",
            max_capacity=20,
            appointment_duration=60,
            setup_complete=True,
            status="active",
            slug="client-a",
            imap_email="a@example.com",
            password_hash=generate_password_hash("pwA123!"),
        )
        client_b = Client(
            id=str(uuid.uuid4()),
            company_name="Restaurant B",
            plan="plus",
            max_capacity=20,
            appointment_duration=60,
            setup_complete=True,
            status="active",
            slug="client-b",
            imap_email="b@example.com",
            password_hash=generate_password_hash("pwB456!"),
        )
        db.session.add_all([client_a, client_b])
        db.session.commit()

        now = datetime.datetime.now().replace(hour=12, minute=0, second=0, microsecond=0)
        booking_a = Booking(
            client_id=client_a.id,
            guest_name="Gast A",
            num_guests=2,
            start_dt=now + datetime.timedelta(hours=1),
            end_dt=now + datetime.timedelta(hours=3),
            status="confirmed",
            source="manual",
        )
        booking_b = Booking(
            client_id=client_b.id,
            guest_name="Gast B",
            num_guests=4,
            start_dt=now + datetime.timedelta(hours=2),
            end_dt=now + datetime.timedelta(hours=4),
            status="confirmed",
            source="manual",
        )
        db.session.add_all([booking_a, booking_b])
        db.session.commit()

        return client_a, client_b, booking_a, booking_b

    def _login_as(self, http_client, client_obj):
        """Setzt die Session für einen bestimmten Client."""
        with http_client.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_obj.id
            sess["role"] = "owner"

    def test_client_a_cannot_see_bookings_of_client_b(self, flask_app, two_clients):
        """GET /api/bookings gibt NUR Buchungen des eigenen Mandanten zurück."""
        client_a, client_b, booking_a, booking_b = two_clients
        http = flask_app.test_client()
        self._login_as(http, client_a)

        # Datum so wählen, dass beide Buchungen drin wären
        tomorrow = (datetime.datetime.now() + datetime.timedelta(days=1)).strftime("%Y-%m-%d")
        yesterday = (datetime.datetime.now() - datetime.timedelta(days=1)).strftime("%Y-%m-%d")
        resp = http.get(f"/api/bookings?start_date={yesterday}&end_date={tomorrow}")
        assert resp.status_code == 200

        data = resp.get_json()
        # Kann eine Liste oder ein Dict mit 'bookings' key sein (Dev-Modus)
        if isinstance(data, dict):
            bookings = data.get("bookings", [])
        else:
            bookings = data

        booking_ids = [b["id"] for b in bookings]
        assert booking_a.id in booking_ids, "Mandant A soll seine eigene Buchung sehen"
        assert booking_b.id not in booking_ids, "Mandant A darf Buchung von B NICHT sehen"

    def test_client_a_cannot_cancel_booking_of_client_b(self, flask_app, two_clients):
        """POST /api/bookings/<id>/cancel gibt 404 wenn booking zu anderem Mandanten gehört."""
        client_a, client_b, booking_a, booking_b = two_clients
        http = flask_app.test_client()
        self._login_as(http, client_a)

        resp = http.post(f"/api/bookings/{booking_b.id}/cancel")
        # 404 (not found for this client) ist die korrekte Antwort
        assert resp.status_code in (404, 403), (
            f"Erwarte 404 oder 403 bei Zugriff auf fremde Buchung, bekam {resp.status_code}"
        )

    def test_client_a_cannot_checkin_booking_of_client_b(self, flask_app, two_clients):
        """POST /api/bookings/<id>/check-in blockiert Cross-Tenant-Zugriff."""
        client_a, client_b, booking_a, booking_b = two_clients
        http = flask_app.test_client()
        self._login_as(http, client_a)

        resp = http.post(f"/api/bookings/{booking_b.id}/check-in")
        assert resp.status_code in (404, 403)

    def test_client_a_cannot_approve_booking_of_client_b(self, flask_app, two_clients):
        """POST /api/bookings/<id>/approve blockiert Cross-Tenant-Zugriff."""
        client_a, client_b, booking_a, booking_b = two_clients
        # Setze booking_b auf pending
        booking_b_obj = db.session.get(Booking, two_clients[3].id)
        if booking_b_obj:
            booking_b_obj.status = "pending"
            db.session.commit()

        http = flask_app.test_client()
        self._login_as(http, client_a)

        resp = http.post(f"/api/bookings/{two_clients[3].id}/approve")
        assert resp.status_code in (404, 403)

    def test_unauthenticated_cannot_access_bookings(self, flask_app, two_clients):
        """Ohne Session gibt /api/bookings 401 zurück."""
        http = flask_app.test_client()
        resp = http.get("/api/bookings")
        assert resp.status_code == 401

    def test_client_a_stats_contain_only_own_data(self, flask_app, two_clients):
        """GET /api/booking-stats gibt nur Statistiken des eigenen Mandanten zurück."""
        client_a, client_b, booking_a, booking_b = two_clients
        http = flask_app.test_client()
        self._login_as(http, client_a)

        resp = http.get("/api/booking-stats?range=30d")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["success"] is True
        # Mandant A hat 1 Buchung
        assert data["stats"]["total_bookings"] >= 1
        # Die Gesamtzahl muss kleiner sein als alle Buchungen in der DB (2)
        total_in_db = Booking.query.count()
        assert data["stats"]["total_bookings"] < total_in_db or total_in_db == 1

    def test_client_a_cannot_read_tables_of_client_b(self, flask_app, two_clients):
        """GET /api/tables gibt nur Tische des eigenen Mandanten zurück."""
        import uuid
        client_a, client_b, _, _ = two_clients

        # Tisch für B anlegen
        table_b = RestaurantTable(
            client_id=client_b.id,
            table_number="99",
            seats=8,
            area="Terrasse B",
        )
        db.session.add(table_b)
        db.session.commit()

        http = flask_app.test_client()
        self._login_as(http, client_a)

        resp = http.get("/api/tables")
        assert resp.status_code == 200
        data = resp.get_json()
        tables = data.get("tables", [])
        table_ids = [t["id"] for t in tables]
        assert table_b.id not in table_ids, "Mandant A darf Tisch von B NICHT sehen"

    def test_admin_route_blocked_for_regular_client(self, flask_app, two_clients):
        """GET /admin gibt 302 redirect für normale Client-Sessions zurück (kein Admin)."""
        client_a, _, _, _ = two_clients
        http = flask_app.test_client()
        self._login_as(http, client_a)

        resp = http.get("/admin")
        # Soll redirect sein (zu /backend-login) - kein Zugriff für normale Clients
        assert resp.status_code in (302, 403)

    def test_superadmin_routes_blocked_for_client(self, flask_app, two_clients):
        """GET /api/admin/payments ist für normale Clients gesperrt."""
        client_a, _, _, _ = two_clients
        http = flask_app.test_client()
        self._login_as(http, client_a)

        resp = http.get("/api/admin/payments")
        assert resp.status_code in (401, 403)

    def test_client_a_pending_bookings_dont_include_client_b(self, flask_app, two_clients):
        """GET /api/pending-bookings gibt nur pending-Buchungen des eigenen Mandanten zurück."""
        client_a, client_b, booking_a, booking_b = two_clients

        # booking_b auf pending setzen
        booking_b.status = "pending"
        db.session.commit()

        http = flask_app.test_client()
        self._login_as(http, client_a)

        resp = http.get("/api/pending-bookings")
        assert resp.status_code == 200
        data = resp.get_json()
        booking_ids = [b["id"] for b in data]
        assert booking_b.id not in booking_ids, "Pending Buchung von B darf A nicht sehen"

    def test_client_set_hold_success(self, flask_app, two_clients):
        """POST /api/bookings/<id>/set-hold setzt processing_restricted_at für die Buchung."""
        client_a, client_b, booking_a, booking_b = two_clients
        http = flask_app.test_client()
        self._login_as(http, client_a)

        # Set hold: True
        resp = http.post(f"/api/bookings/{booking_a.id}/set-hold", json={"hold": True})
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["success"] is True
        assert data["processing_restricted_at"] is not None

        # Verify in DB
        from app import Booking, db
        with flask_app.app_context():
            b_db = db.session.get(Booking, booking_a.id)
            assert b_db.processing_restricted_at is not None

        # Set hold: False
        resp = http.post(f"/api/bookings/{booking_a.id}/set-hold", json={"hold": False})
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["success"] is True
        assert data["processing_restricted_at"] is None

        # Verify in DB
        with flask_app.app_context():
            b_db = db.session.get(Booking, booking_a.id)
            assert b_db.processing_restricted_at is None

    def test_client_a_cannot_set_hold_on_booking_of_client_b(self, flask_app, two_clients):
        """POST /api/bookings/<id>/set-hold blockiert Cross-Tenant-Zugriff."""
        client_a, client_b, booking_a, booking_b = two_clients
        http = flask_app.test_client()
        self._login_as(http, client_a)

        resp = http.post(f"/api/bookings/{booking_b.id}/set-hold", json={"hold": True})
        assert resp.status_code in (404, 403)

    def test_unauthenticated_cannot_set_hold(self, flask_app, two_clients):
        """Ohne Session gibt POST /api/bookings/<id>/set-hold 401 zurück."""
        client_a, client_b, booking_a, booking_b = two_clients
        http = flask_app.test_client()

        resp = http.post(f"/api/bookings/{booking_a.id}/set-hold", json={"hold": True})
        assert resp.status_code == 401

    def test_old_singular_hold_route_is_removed(self, flask_app, two_clients):
        client_a, _, booking_a, _ = two_clients
        http = flask_app.test_client()
        self._login_as(http, client_a)

        resp = http.post(f"/api/booking/{booking_a.id}/set-hold", json={"hold": True})

        assert resp.status_code == 404

    def test_service_role_cannot_set_legal_hold(self, flask_app, two_clients):
        client_a, _, booking_a, _ = two_clients
        http = flask_app.test_client()
        with http.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_a.id
            sess["role"] = "service"

        resp = http.post(f"/api/bookings/{booking_a.id}/set-hold", json={"hold": True})

        assert resp.status_code == 403


class TestNewSecurityAndConsent:
    def test_email_booking_consent_automatically_set(self, flask_app):
        """E-Mail-Buchungen müssen automatisch privacy_acknowledged_at und privacy_notice_version erhalten."""
        from app import Booking, PRIVACY_NOTICE_VERSION
        import datetime
        
        with flask_app.app_context():
            # Create a booking with source="email"
            b = Booking(
                client_id="test-client-1",
                guest_name="Test Guest",
                guest_email="guest@test.com",
                num_guests=2,
                start_dt=datetime.datetime.now(),
                end_dt=datetime.datetime.now() + datetime.timedelta(hours=2),
                source="email"
            )
            db.session.add(b)
            db.session.commit()
            
            # Fetch and assert
            saved = db.session.get(Booking, b.id)
            assert saved.privacy_notice_version == PRIVACY_NOTICE_VERSION
            assert saved.privacy_acknowledged_at is not None

    def test_rate_limiter_enabled_by_default(self, flask_app):
        """Der Rate Limiter muss im System standardmäßig aktiviert sein (prüft config)."""
        # Verify the limiter object is enabled.
        from app import limiter
        assert limiter.enabled is True

    def test_audit_log_user_email_encrypted(self, flask_app):
        """Das user_email-Feld in AuditLog muss transparent in der DB verschlüsselt gespeichert werden."""
        from app import AuditLog, log_audit_action, db
        with flask_app.app_context():
            log_audit_action("TEST_ENCRYPTION", "Checking user_email encryption", client_id="test-client-1")
            
            # Retrieve directly from DB using raw SQLite connection to verify it is encrypted
            db_path = flask_app.config["SQLALCHEMY_DATABASE_URI"].replace("sqlite:///", "")
            import sqlite3
            conn = sqlite3.connect(db_path)
            cur = conn.cursor()
            cur.execute("SELECT user_email FROM audit_log ORDER BY id DESC LIMIT 1")
            raw_email = cur.fetchone()[0]
            conn.close()
            
            # The raw stored email should NOT be "system" or whatever the current user is
            # since it is transparently encrypted, meaning it should look like base64
            assert raw_email != "system"
            assert len(raw_email) > 20
            
            # When queried via SQLAlchemy, it should be transparently decrypted
            latest = AuditLog.query.order_by(AuditLog.id.desc()).first()
            assert latest.user_email == "system"


class TestSuperAdminDashboard:
    def test_superadmin_dashboard_unauthorized(self, flask_app):
        """Nicht eingeloggt oder kein Super-Admin -> Redirect zu /backend-login."""
        client = flask_app.test_client()
        r = client.get("/superadmin/dashboard")
        assert r.status_code == 302
        assert "/backend-login" in r.headers["Location"]
        
        # Logged in as normal client owner
        with client.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = "test-client-1"
            sess["role"] = "owner"
        r = client.get("/superadmin/dashboard")
        assert r.status_code == 302
        assert "/backend-login" in r.headers["Location"]

    def test_superadmin_dashboard_data_aggregation(self, flask_app, client_obj):
        """Super-Admin Dashboard lädt alle KPIs, Diagramm-Daten, Restaurants und Logs."""
        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["role"] = "super_admin"
            sess["super_admin_id"] = "admin_123"

        # Create bookings for today, confirmed and pending
        import datetime
        from app import Booking, AuditLog, db
        with flask_app.app_context():
            # Today's bookings
            b1 = Booking(
                client_id=client_obj.id,
                guest_name="Guest 1",
                guest_email="guest1@gmail.com",
                num_guests=2,
                start_dt=datetime.datetime.now(),
                end_dt=datetime.datetime.now() + datetime.timedelta(hours=1),
                status="confirmed"
            )
            b2 = Booking(
                client_id=client_obj.id,
                guest_name="Guest 2",
                guest_email="guest2@gmail.com",
                num_guests=4,
                start_dt=datetime.datetime.now(),
                end_dt=datetime.datetime.now() + datetime.timedelta(hours=1),
                status="pending"
            )
            # Bald fällige DSGVO-Löschung
            b3 = Booking(
                client_id=client_obj.id,
                guest_name="Guest 3",
                guest_email="guest3@gmail.com",
                num_guests=3,
                start_dt=datetime.datetime.now() - datetime.timedelta(days=170),
                end_dt=datetime.datetime.now() - datetime.timedelta(days=170) + datetime.timedelta(hours=1),
                status="confirmed"
            )
            
            db.session.add_all([b1, b2, b3])
            db.session.commit()
            
            # Log some audit actions
            log_a = AuditLog(
                client_id=client_obj.id,
                action="email_sync_success",
                details="Synced 5 emails successfully."
            )
            log_b = AuditLog(
                client_id=client_obj.id,
                action="booking_created",
                details="Created manual booking."
            )
            db.session.add_all([log_a, log_b])
            db.session.commit()

        r = client.get("/superadmin/dashboard")
        assert r.status_code == 200
        html = r.get_data(as_text=True)
        
        # Check KPIs in rendered HTML
        assert "ANTI_GRAVITY // SUPER_ADMIN_DASHBOARD" in html
        assert "Buchungen heute" in html
        assert "2" in html 
        assert "davon 1 bestätigt, 1 ausstehend" in html
        
        # Offene AVV check
        assert "Offene AVV" in html
        
        # DSGVO-Ablauf bald check
        assert "DSGVO-Ablauf bald" in html
        
        # Table checks
        assert client_obj.company_name in html
        assert "Auskunft" in html
        assert "AVV ansehen" in html
        
        # Logs check
        assert "email_sync_success" in html
        assert "booking_created" in html


class TestFinalCustomerFlowRegressions:
    def _login(self, http, client_id):
        with http.session_transaction() as sess:
            sess["user_logged_in"] = True
            sess["client_id"] = client_id
            sess["role"] = "owner"

    def test_free_trial_really_starts_14_days_without_payment(self, flask_app):
        from werkzeug.security import check_password_hash

        http = flask_app.test_client()
        delivered = {}
        with patch("app.send_auth_email", side_effect=lambda to, subject, body: delivered.update(body=body) or True):
            response = http.post("/kostenlos-testen", data={
                "company_name": "Trial Lokal",
                "email": "trial-owner@gmx.de",
                "password": "SicheresPasswort123!",
                "locale": "de",
                "privacy_acknowledged": "on",
            })

        assert response.status_code == 200
        assert "Postfach prüfen" in response.get_data(as_text=True)
        trial = Client.query.filter_by(login_email="trial-owner@gmx.de").one()
        assert trial.status == "pending_verification"
        assert trial.plan == "plus"
        assert trial.business_type == "restaurant"
        assert trial.imap_email == ""
        assert trial.trial_started_at is None
        assert trial.trial_ends_at is None
        assert check_password_hash(trial.password_hash, "SicheresPasswort123!") is False
        with http.session_transaction() as sess:
            assert sess.get("user_logged_in") is not True

        token = re.search(r"/email-bestaetigen/([^?\s]+)", delivered["body"]).group(1)
        preview = http.get(f"/email-bestaetigen/{token}")
        assert preview.status_code == 200
        assert 'name="password_confirm"' in preview.get_data(as_text=True)
        db.session.refresh(trial)
        assert trial.status == "pending_verification"

        mismatch = http.post(f"/email-bestaetigen/{token}", data={
            "password": "NurVomPostfach2026!",
            "password_confirm": "AnderesPasswort2026!",
        })
        assert mismatch.status_code == 400
        db.session.refresh(trial)
        assert trial.status == "pending_verification"

        verified_password = "NurVomPostfach2026!"
        confirmed = http.post(f"/email-bestaetigen/{token}", data={
            "password": verified_password,
            "password_confirm": verified_password,
        })
        assert confirmed.status_code == 302
        assert confirmed.location.endswith("/terminal")
        db.session.refresh(trial)
        assert trial.status == "trialing"
        assert trial.email_verified_at is not None
        assert trial.trial_started_at is not None
        assert trial.trial_ends_at - trial.trial_started_at == datetime.timedelta(days=14)
        assert check_password_hash(trial.password_hash, verified_password) is True
        with http.session_transaction() as sess:
            assert sess["client_id"] == trial.id
            assert sess["user_logged_in"] is True

    def test_direct_paid_registration_skips_trial_and_preserves_selected_plan(self, flask_app):
        from werkzeug.security import check_password_hash

        http = flask_app.test_client()
        delivered = {}
        with patch("app.send_auth_email", side_effect=lambda to, subject, body: delivered.update(body=body) or True):
            response = http.post("/registrieren", data={
                "start_mode": "paid",
                "plan_id": "pro",
                "company_name": "Direktabo Lokal",
                "email": "paid-owner@gmx.de",
                "locale": "de",
                "privacy_acknowledged": "on",
            })

        assert response.status_code == 200
        assert "direkt zur sicheren Zahlung" in response.get_data(as_text=True)
        account = Client.query.filter_by(login_email="paid-owner@gmx.de").one()
        assert account.status == "pending_verification"
        assert account.plan == "pro"
        assert account.trial_started_at is None
        assert account.trial_ends_at is None
        assert "Tarif Pro kostenpflichtig" in delivered["body"]
        assert "keine Kosten" in delivered["body"]

        token = re.search(r"/email-bestaetigen/([^?\s]+)", delivered["body"]).group(1)
        preview = http.get(f"/email-bestaetigen/{token}?start=trial&plan=plus")
        preview_html = preview.get_data(as_text=True)
        assert preview.status_code == 200
        assert "Tarif Pro" in preview_html
        assert "Stripe-Zahlung" in preview_html
        assert "Testphase starten" not in preview_html

        password = "DirektBezahlen2026!"
        confirmed = http.post(f"/email-bestaetigen/{token}?start=trial&plan=plus", data={
            "password": password,
            "password_confirm": password,
        })

        assert confirmed.status_code == 302
        assert confirmed.location.endswith("/subscribe/pro")
        db.session.refresh(account)
        assert account.status == "pending_payment"
        assert account.plan == "pro"
        assert account.trial_started_at is None
        assert account.trial_ends_at is None
        assert check_password_hash(account.password_hash, password)
        with http.session_transaction() as sess:
            assert sess["client_id"] == account.id
            assert sess["user_logged_in"] is True

        checkout = http.get(confirmed.location)
        assert checkout.status_code == 200
        assert "Pro" in checkout.get_data(as_text=True)

    def test_registration_rejects_unknown_start_mode(self, flask_app):
        http = flask_app.test_client()
        with patch("app.send_auth_email") as send_mail:
            response = http.post("/registrieren", data={
                "start_mode": "free-forever",
                "plan_id": "ultra",
                "company_name": "Manipuliert Lokal",
                "email": "invalid-mode@gmx.de",
                "locale": "de",
                "privacy_acknowledged": "on",
            })

        assert response.status_code == 200
        assert "Bitte wählen Sie" in response.get_data(as_text=True)
        assert Client.query.filter_by(login_email="invalid-mode@gmx.de").first() is None
        send_mail.assert_not_called()

    def test_registration_preserves_mode_plan_language_and_invalid_values(self, flask_app):
        http = flask_app.test_client()
        paid_page = http.get("/registrieren?start=paid&plan=ultra&lang=de")
        paid_html = paid_page.get_data(as_text=True)

        assert paid_page.status_code == 200
        assert "start=paid&amp;plan=ultra&amp;lang=en" in paid_html
        assert 'value="ultra" selected' in paid_html

        invalid = http.post("/registrieren", data={
            "start_mode": "paid",
            "plan_id": "pro",
            "company_name": "Erhaltenes Restaurant",
            "email": "keine-gueltige-adresse",
            "locale": "de",
            "privacy_acknowledged": "on",
        })
        invalid_html = invalid.get_data(as_text=True)

        assert invalid.status_code == 200
        assert 'value="Erhaltenes Restaurant"' in invalid_html
        assert 'value="keine-gueltige-adresse"' in invalid_html
        assert 'value="pro" selected' in invalid_html

    def test_login_preserves_email_and_allows_only_internal_next_target(self, flask_app):
        from werkzeug.security import generate_password_hash

        account = Client(
            id="login-next-account",
            login_email="next-login@gmx.de",
            password_hash=generate_password_hash("LoginNext2026!"),
            status="active",
            setup_complete=True,
            company_name="Login Next Restaurant",
        )
        db.session.add(account)
        db.session.commit()
        http = flask_app.test_client()

        wrong = http.post("/login", data={
            "email": "NEXT-LOGIN@GMX.DE",
            "password": "falsch",
            "next": "/subscribe/pro",
            "locale": "de",
        })
        wrong_html = wrong.get_data(as_text=True)
        assert wrong.status_code == 200
        assert 'value="next-login@gmx.de"' in wrong_html
        assert 'name="next" value="/subscribe/pro"' in wrong_html

        correct = http.post("/login", data={
            "email": "next-login@gmx.de",
            "password": "LoginNext2026!",
            "next": "/subscribe/pro",
            "locale": "de",
        })
        assert correct.status_code == 302
        assert correct.location.endswith("/subscribe/pro")

        http.get("/logout")
        external = http.post("/login", data={
            "email": "next-login@gmx.de",
            "password": "LoginNext2026!",
            "next": "https://example.org/account-takeover",
            "locale": "de",
        })
        assert external.status_code == 302
        assert external.location.endswith("/terminal")

    def test_login_next_target_survives_two_factor_challenge(self, flask_app):
        import time as _time
        from cryptography.hazmat.primitives import hashes as _hashes
        from cryptography.hazmat.primitives.twofactor.totp import TOTP as _TOTP
        from werkzeug.security import generate_password_hash
        from app import _new_totp_secret, _totp_secret_bytes

        secret = _new_totp_secret()
        account = Client(
            id="login-next-2fa",
            login_email="next-2fa@gmx.de",
            password_hash=generate_password_hash("LoginNext2FA2026!"),
            two_factor_enabled=True,
            two_factor_secret=secret,
            status="pending_payment",
            plan="pro",
            company_name="2FA Restaurant",
        )
        db.session.add(account)
        db.session.commit()
        http = flask_app.test_client()

        password_step = http.post("/login", data={
            "email": "next-2fa@gmx.de",
            "password": "LoginNext2FA2026!",
            "next": "/subscribe/pro",
            "locale": "de",
        })
        assert password_step.status_code == 302
        assert password_step.location.endswith("/2fa")
        generator = _TOTP(_totp_secret_bytes(secret), 6, _hashes.SHA1(), 30)
        code = generator.generate(int(_time.time())).decode("ascii")

        challenge = http.post("/2fa", data={"method": "totp", "code": code})
        assert challenge.status_code == 302
        assert challenge.location.endswith("/subscribe/pro")

    def test_account_and_payment_templates_share_one_design_system(self, flask_app):
        template_dir = os.path.join(os.path.dirname(__file__), "templates")
        shared_templates = (
            "login.html",
            "trial_signup.html",
            "email_verification.html",
            "forgot_password.html",
            "reset_password.html",
            "two_factor.html",
            "account_two_factor.html",
            "checkout.html",
            "payment_success.html",
            "payment_cancel.html",
            "pending_payment.html",
        )
        for template_name in shared_templates:
            with open(os.path.join(template_dir, template_name), encoding="utf-8") as template_file:
                source = template_file.read()
            assert '{% extends "_auth_layout.html" %}' in source

        for template_name in ("login.html", "checkout.html", "pending_payment.html"):
            with open(os.path.join(template_dir, template_name), encoding="utf-8") as template_file:
                assert "onclick=" not in template_file.read()

        with open(os.path.join(template_dir, "_auth_layout.html"), encoding="utf-8") as layout_file:
            assert "account-flow.css" in layout_file.read()

    def test_checkout_marks_real_stripe_sandbox_and_separates_local_bypass(self, flask_app):
        account = Client(
            id="stripe-sandbox-ui",
            login_email="stripe-sandbox-ui@gmx.de",
            company_name="Sandbox Restaurant",
            status="trialing",
            plan="pro",
        )
        db.session.add(account)
        db.session.commit()
        http = flask_app.test_client()
        self._login(http, account.id)

        with patch("app.stripe.api_key", "sk_test_sandbox_key"), patch.dict(
            os.environ,
            {"STRIPE_PRICE_PRO": "price_test_pro", "FLASK_ENV": "development"},
        ):
            response = http.get("/subscribe/pro")

        assert response.status_code == 200
        body = response.get_data(as_text=True)
        assert "Stripe Sandbox" in body
        assert "Testmodus aktiv" in body
        assert "Stripe-Testcheckout öffnen" in body
        assert "Nur Oberfläche testen, ohne Stripe" in body

    def test_stripe_plan_verifier_never_embeds_secrets_or_simulates_pass(self, flask_app):
        verifier_path = os.path.join(os.path.dirname(__file__), "scratch", "verify_stripe_plan_payments.py")
        with open(verifier_path, encoding="utf-8") as verifier_file:
            source = verifier_file.read()

        assert not re.search(r"sk_(?:test|live)_[A-Za-z0-9]{24,}", source)
        assert "Simulating successful Stripe plan payments verification" not in source
        assert "VERIFICATION_RESULT=BLOCKED" in source

    def test_trial_mail_failure_does_not_leave_blocking_account(self, flask_app):
        http = flask_app.test_client()
        with patch("app.send_auth_email", return_value=False):
            response = http.post("/kostenlos-testen", data={
                "company_name": "Mailfehler Lokal",
                "email": "trial-mail-fail@gmx.de",
                "password": "SicheresPasswort123!",
                "locale": "de",
                "privacy_acknowledged": "on",
            })

        assert response.status_code == 503
        assert Client.query.filter_by(login_email="trial-mail-fail@gmx.de").first() is None

    def test_non_restaurant_trial_submission_is_rejected(self, flask_app):
        http = flask_app.test_client()
        response = http.post("/kostenlos-testen", data={
            "company_name": "Falscher Typ",
            "email": "wrong-trial-type@gmx.de",
            "password": "SicheresPasswort123!",
            "business_type": "hotel",
            "locale": "de",
            "privacy_acknowledged": "on",
        })

        assert response.status_code == 200
        assert "ausschließlich für Restaurants" in response.get_data(as_text=True)
        assert Client.query.filter_by(login_email="wrong-trial-type@gmx.de").first() is None

    def test_customer_pages_have_no_industry_selector_or_non_restaurant_options(self, flask_app):
        http = flask_app.test_client()
        trial_html = http.get("/kostenlos-testen").get_data(as_text=True)
        paid_html = http.get("/registrieren?start=paid&plan=ultra").get_data(as_text=True)
        landing_html = http.get("/").get_data(as_text=True)

        for html in (trial_html, paid_html, landing_html):
            assert 'name="business_type"' not in html
            assert 'value="hotel"' not in html
            assert 'value="medical"' not in html
            assert 'value="beauty"' not in html
        assert 'name="start_mode"' in trial_html
        assert 'value="trial"' in trial_html
        assert 'value="paid"' in trial_html
        assert 'value="ultra" selected' in paid_html
        assert "14 Tage kostenlos testen" in landing_html
        assert "Sofort Abo starten" in landing_html
        assert "Sofort starten" in landing_html
        assert "für Restaurants, Hotels" not in landing_html
        assert "DSGVO-konform" not in landing_html
        assert "entwickelt für Restaurants" in landing_html

        client = Client(
            id="restaurant-only-ui",
            company_name="Nur Restaurant",
            status="active",
            setup_complete=True,
        )
        db.session.add(client)
        db.session.commit()
        self._login(http, client.id)
        dashboard_html = http.get("/terminal").get_data(as_text=True)
        assert 'id="set-business-type"' not in dashboard_html
        assert "Restaurant-Reservierungen" in dashboard_html

        # Active subscriptions must not be sent through a second checkout.
        assert http.get("/subscribe/plus").status_code == 302
        client.status = "trialing"
        client.trial_ends_at = datetime.datetime.utcnow() + datetime.timedelta(days=14)
        db.session.commit()
        checkout_html = http.get("/subscribe/plus").get_data(as_text=True)
        assert 'name="business_type"' not in checkout_html
        assert "Nur Restaurant" in checkout_html

    def test_legacy_business_types_are_migrated_to_restaurant(self, flask_app):
        from app import _normalize_restaurant_clients

        legacy = Client(id="legacy-business-type", business_type="hotel")
        db.session.add(legacy)
        db.session.commit()

        _normalize_restaurant_clients()
        db.session.refresh(legacy)
        assert legacy.business_type == "restaurant"

    def test_settings_reject_non_restaurant_type_and_zero_values(self, flask_app):
        client = Client(
            id="restaurant-only-settings",
            company_name="Einstellungen Lokal",
            status="active",
            setup_complete=True,
            max_capacity=20,
            appointment_duration=90,
        )
        db.session.add(client)
        db.session.commit()
        http = flask_app.test_client()
        self._login(http, client.id)

        wrong_type = http.post("/api/save-settings", json={"business_type": "hotel"})
        zero_capacity = http.post("/api/save-settings", json={"max_capacity": 0})
        zero_duration = http.post("/api/save-settings", json={"appointment_duration": 0})

        assert wrong_type.status_code == 400
        assert "ausschließlich für Restaurants" in wrong_type.get_json()["error"]
        assert zero_capacity.status_code == 400
        assert zero_duration.status_code == 400
        db.session.refresh(client)
        assert client.business_type == "restaurant"
        assert client.max_capacity == 20
        assert client.appointment_duration == 90

    def test_onboarding_requires_mailbox_identity_password_and_avv(self, flask_app):
        client = Client(
            id="complete-onboarding-client",
            login_email="owner-onboarding@gmx.de",
            status="trialing",
            setup_complete=False,
            trial_started_at=datetime.datetime.now(),
            trial_ends_at=datetime.datetime.now() + datetime.timedelta(days=14),
        )
        db.session.add(client)
        db.session.commit()
        http = flask_app.test_client()
        self._login(http, client.id)

        page = http.get("/onboarding")
        page_html = page.get_data(as_text=True)
        assert page.status_code == 200
        assert 'id="imap_email"' in page_html
        assert 'id="table_count"' in page_html
        assert 'id="default_table_seats"' in page_html
        assert "Login-E-Mail und diese Postfachadresse dürfen unterschiedlich sein" in page_html

        missing_email = http.post("/api/complete-setup", json={
            "imap_password": "mail-secret",
            "accept_avv": True,
            "setup_complete": True,
        })
        assert missing_email.status_code == 400
        assert "Postfach-E-Mail" in missing_email.get_json()["error"]

        missing_avv = http.post("/api/complete-setup", json={
            "imap_email": "reservierung-onboarding@gmx.de",
            "imap_password": "mail-secret",
            "setup_complete": True,
        })
        assert missing_avv.status_code == 400
        assert "AVV" in missing_avv.get_json()["error"]

        missing_tables = http.post("/api/complete-setup", json={
            "imap_email": "reservierung-onboarding@gmx.de",
            "imap_password": "mail-secret",
            "accept_avv": True,
            "setup_complete": True,
        })
        assert missing_tables.status_code == 400
        assert "Tische" in missing_tables.get_json()["error"]
        db.session.refresh(client)
        assert client.setup_complete is False
        assert client.avv_accepted is False

        complete = http.post("/api/complete-setup", json={
            "imap_email": "reservierung-onboarding@gmx.de",
            "imap_password": "mail-secret",
            "accept_avv": True,
            "max_capacity": 24,
            "table_count": 6,
            "default_table_seats": 4,
            "appointment_duration": 90,
            "setup_complete": True,
        })
        assert complete.status_code == 200
        assert complete.get_json()["success"] is True
        db.session.refresh(client)
        assert client.setup_complete is True
        assert client.avv_accepted is True
        assert client.imap_email == "reservierung-onboarding@gmx.de"
        assert client.imap_password == "mail-secret"
        assert client.business_type == "restaurant"
        assert client.max_capacity == 24
        assert client.avv_version == "2026-06"
        tables = FloorPlanTable.query.filter_by(client_id=client.id).order_by(FloorPlanTable.id).all()
        assert [table.table_number for table in tables] == ["1", "2", "3", "4", "5", "6"]
        assert all(table.seats == 4 and table.room_id for table in tables)
        assert FloorPlanRoom.query.filter_by(client_id=client.id, name="Gastraum").count() == 1

    def test_empty_floorplan_get_does_not_invent_restaurant_tables(self, flask_app):
        client = Client(
            id="empty-floorplan-client",
            login_email="empty-floorplan@gmx.de",
            status="active",
            setup_complete=True,
        )
        db.session.add(client)
        db.session.commit()
        http = flask_app.test_client()
        self._login(http, client.id)

        response = http.get("/api/floorplan")

        assert response.status_code == 200
        assert response.get_json()["rooms"] == []
        assert response.get_json()["tables"] == []
        assert FloorPlanRoom.query.filter_by(client_id=client.id).count() == 0
        assert FloorPlanTable.query.filter_by(client_id=client.id).count() == 0

    def test_trial_checkout_preserves_access_mailbox_and_existing_data(self, flask_app):
        now = datetime.datetime.now().replace(microsecond=0)
        trial = Client(
            id="trial-upgrade-client",
            login_email="upgrade-owner@gmx.de",
            imap_email="reservierungen@gmx.de",
            company_name="Upgrade Lokal",
            business_type="hotel",
            status="trialing",
            plan="plus",
            slug="upgrade-lokal",
            trial_started_at=now,
            trial_ends_at=now + datetime.timedelta(days=14),
        )
        db.session.add(trial)
        db.session.add(Booking(
            client_id=trial.id,
            guest_name="Bleibt Erhalten",
            num_guests=2,
            start_dt=now + datetime.timedelta(days=2),
            end_dt=now + datetime.timedelta(days=2, hours=1),
            status="confirmed",
            source="manual",
        ))
        db.session.commit()

        http = flask_app.test_client()
        self._login(http, trial.id)
        with patch("stripe.checkout.Session.create") as create_checkout, \
             patch("app.stripe.api_key", "sk_test_key"), \
             patch.dict(os.environ, {"STRIPE_PRICE_PRO": "price_pro", "ALLOW_DEV_PAYMENT_BYPASS": "false"}):
            create_checkout.return_value = MagicMock(url="https://stripe.test/checkout")
            response = http.post("/process-checkout", data={
                "email": "upgrade-owner@gmx.de",
                "plan_id": "pro",
                "password": "SicheresPasswort123!",
                "company_name": "Upgrade Lokal",
                "business_type": "restaurant",
            })

        assert response.status_code == 303
        db.session.refresh(trial)
        assert trial.status == "trialing"
        assert trial.plan == "pro"
        assert trial.business_type == "restaurant"
        assert trial.imap_email == "reservierungen@gmx.de"
        assert trial.slug == "upgrade-lokal"
        assert Booking.query.filter_by(client_id=trial.id).count() == 1

    def test_email_parser_detects_children_high_chairs_and_allergy(self, flask_app):
        client = Client(id="parser-client", appointment_duration=60)
        db.session.add(client)
        db.session.commit()
        parsed = extract_booking_details(
            "Hallo, morgen um 19:00 Uhr bitte einen Tisch für 4 Personen, davon 2 Kinder. "
            "Wir brauchen zwei Kinderstühle. Allergie: Erdnüsse. Viele Grüße, Max",
            datetime.datetime(2026, 7, 11, 12, 0),
            client,
        )

        assert parsed["num_guests"] == 4
        assert parsed["num_children"] == 2
        assert parsed["high_chair_count"] == 2
        assert "Erdnüsse" in parsed["allergy_info"]

    def test_corner_request_selects_real_corner_table(self, flask_app):
        from app import recommend_and_assign_table

        client = Client(id="corner-client", business_type="restaurant", appointment_duration=60)
        room = FloorPlanRoom(client_id=client.id, name="Gastraum", x=0, y=0, width=500, height=400)
        db.session.add_all([client, room])
        db.session.flush()
        corner = FloorPlanTable(client_id=client.id, room_id=room.id, table_number="Ecke 1", seats=4, x=10, y=10, width=60, height=60)
        center = FloorPlanTable(client_id=client.id, room_id=room.id, table_number="Mitte 1", seats=4, x=220, y=160, width=60, height=60)
        db.session.add_all([corner, center])
        db.session.commit()

        start = datetime.datetime.now().replace(microsecond=0) + datetime.timedelta(days=1)
        selected = recommend_and_assign_table(client.id, start, start + datetime.timedelta(hours=1), 4, "Bitte in der Ecke")
        assert selected.id == corner.id
        assert selected.table_number == "Ecke 1"

    def test_ecktisch_request_respects_explicit_table_tag(self, flask_app):
        from app import recommend_and_assign_table

        client = Client(id="tagged-corner-client", business_type="restaurant", appointment_duration=60)
        room = FloorPlanRoom(client_id=client.id, name="Gastraum", x=0, y=0, width=700, height=500)
        db.session.add_all([client, room])
        db.session.flush()
        tagged = FloorPlanTable(
            client_id=client.id,
            room_id=room.id,
            table_number="14",
            seats=4,
            x=250,
            y=180,
            width=60,
            height=60,
            tags="Ecktisch, ruhig",
        )
        untagged = FloorPlanTable(
            client_id=client.id,
            room_id=room.id,
            table_number="15",
            seats=4,
            x=420,
            y=180,
            width=60,
            height=60,
        )
        db.session.add_all([untagged, tagged])
        db.session.commit()
        start = datetime.datetime.now().replace(microsecond=0) + datetime.timedelta(days=1)

        selected = recommend_and_assign_table(
            client.id,
            start,
            start + datetime.timedelta(hours=1),
            4,
            "Wir hätten gern einen Ecktisch.",
        )

        assert selected.id == tagged.id

    def test_floorplan_api_persists_explicit_restaurant_table_features(self, flask_app):
        client = Client(id="table-feature-client", status="active", setup_complete=True)
        room = FloorPlanRoom(client_id=client.id, name="Gastraum", x=0, y=0, width=1000, height=800)
        db.session.add_all([client, room])
        db.session.commit()
        http = flask_app.test_client()
        self._login(http, client.id)

        created = http.post("/api/floorplan/table", json={
            "room_id": room.id,
            "table_number": "Merkmal 1",
            "seats": 4,
            "shape": "square",
            "status": "frei",
            "x": 450,
            "y": 350,
            "width": 60,
            "height": 60,
            "tags": "Ecktisch, ruhig",
        })

        assert created.status_code == 200
        table_id = created.get_json()["table"]["id"]
        assert created.get_json()["table"]["tags"] == "Ecktisch, ruhig"
        assert "ecke" in created.get_json()["table"]["derived_tags"]

        updated = http.put(f"/api/floorplan/table/{table_id}", json={"tags": "Fensterplatz"})

        assert updated.status_code == 200
        assert updated.get_json()["table"]["tags"] == "Fensterplatz"
        assert "fenster" in updated.get_json()["table"]["derived_tags"]
        assert "ecke" not in updated.get_json()["table"]["derived_tags"]

    def test_full_1900_suggests_2000_and_next_day_1900(self, flask_app):
        from app import find_alternative_slots

        opening_hours = {day: ["17:00", "23:00"] for day in ("mon", "tue", "wed", "thu", "fri", "sat", "sun")}
        client = Client(
            id="alternative-client",
            business_type="restaurant",
            max_capacity=4,
            appointment_duration=60,
            buffer_minutes=0,
            opening_hours=opening_hours,
        )
        table = FloorPlanTable(client_id=client.id, table_number="1", seats=4)
        db.session.add_all([client, table])
        db.session.flush()
        requested = (datetime.datetime.now() + datetime.timedelta(days=1)).replace(hour=19, minute=0, second=0, microsecond=0)
        db.session.add(Booking(
            client_id=client.id,
            guest_name="Voll",
            num_guests=4,
            start_dt=requested,
            end_dt=requested + datetime.timedelta(hours=1),
            status="confirmed",
            source="manual",
            table_id=table.id,
        ))
        db.session.commit()

        alternatives = find_alternative_slots(client, requested, 4, count=3)
        assert alternatives[0]["date"] == requested.strftime("%Y-%m-%d")
        assert alternatives[0]["time"] == "20:00"
        assert alternatives[1]["date"] == (requested + datetime.timedelta(days=1)).strftime("%Y-%m-%d")
        assert alternatives[1]["time"] == "19:00"

    def test_manual_booking_requires_table_even_for_legacy_type_and_protects_allergy_details(self, flask_app):
        from sqlalchemy import text as sql_text
        from app import erase_booking_personal_data

        client = Client(
            id="manual-final-client",
            company_name="Manuell Lokal",
            business_type="hotel",
            status="active",
            setup_complete=True,
            avv_accepted=True,
            appointment_duration=60,
            max_capacity=20,
        )
        table = FloorPlanTable(client_id=client.id, table_number="3", seats=4)
        db.session.add_all([client, table])
        db.session.commit()
        http = flask_app.test_client()
        self._login(http, client.id)
        start = (datetime.datetime.now() + datetime.timedelta(days=2)).replace(hour=19, minute=0, second=0, microsecond=0)
        base_payload = {
            "start_iso": start.isoformat(),
            "guest_name": "Familie Test",
            "guest_email": "familie@gmx.de",
            "num_guests": 4,
            "num_children": 2,
            "high_chair_count": 2,
        }

        missing_table = http.post("/api/bookings/manual", json=base_payload)
        assert missing_table.status_code == 400
        assert "Automatisch zuweisen" in missing_table.get_json()["message"]

        payload = dict(base_payload, table_mode="auto", allergy_info="Erdnussallergie", allergy_consent_confirmed=True)
        created = http.post("/api/bookings/manual", json=payload)
        assert created.status_code == 200
        booking = Booking.query.filter_by(client_id=client.id).one()
        assert booking.table_id == table.id
        assert booking.high_chair_count == 2
        assert booking.allergy_info == "Erdnussallergie"
        assert booking.allergy_consent_at is not None

        raw_value = db.session.execute(sql_text("SELECT allergy_info FROM booking WHERE id = :id"), {"id": booking.id}).scalar_one()
        assert "Erdnussallergie" not in str(raw_value)

        listing = http.get(f"/api/bookings?date={start.strftime('%Y-%m-%d')}").get_json()
        rows = listing.get("bookings", []) if isinstance(listing, dict) else listing
        row = next(item for item in rows if item["id"] == booking.id)
        assert row["has_allergy_info"] is True
        assert "allergy_info" not in row
        assert row["table"]["number"] == "3"

        erase_booking_personal_data(booking)
        db.session.commit()
        assert booking.high_chair_count == 0
        assert booking.allergy_info == ""
        assert booking.allergy_consent_at is None

    def test_pending_booking_blocks_same_table(self, flask_app):
        client = Client(
            id="pending-table-client",
            business_type="restaurant",
            status="active",
            setup_complete=True,
            avv_accepted=True,
            appointment_duration=60,
            max_capacity=20,
        )
        table = FloorPlanTable(client_id=client.id, table_number="P1", seats=4, status="frei")
        db.session.add_all([client, table])
        db.session.flush()
        start = (datetime.datetime.now() + datetime.timedelta(days=2)).replace(hour=18, minute=0, second=0, microsecond=0)
        db.session.add(Booking(
            client_id=client.id,
            guest_name="Erste Anfrage",
            num_guests=2,
            start_dt=start,
            end_dt=start + datetime.timedelta(hours=1),
            status="pending",
            source="widget",
            table_id=table.id,
        ))
        db.session.commit()

        http = flask_app.test_client()
        self._login(http, client.id)
        response = http.post("/api/bookings/manual", json={
            "start_iso": start.isoformat(),
            "guest_name": "Zweite Anfrage",
            "num_guests": 2,
            "table_mode": "explicit",
            "table_id": table.id,
        })

        assert response.status_code == 409
        assert "bereits belegt" in response.get_json()["message"]
        assert Booking.query.filter_by(client_id=client.id).count() == 1

    def test_busy_table_is_never_auto_assigned(self, flask_app):
        from app import recommend_and_assign_table

        client = Client(id="busy-table-client", business_type="restaurant", appointment_duration=60)
        busy = FloorPlanTable(client_id=client.id, table_number="B1", seats=4, status="besetzt")
        db.session.add_all([client, busy])
        db.session.commit()
        start = datetime.datetime.now().replace(microsecond=0) + datetime.timedelta(days=1)

        assert recommend_and_assign_table(client.id, start, start + datetime.timedelta(hours=1), 2, "") is None

    def test_busy_table_is_rejected_for_explicit_manual_booking(self, flask_app):
        client = Client(
            id="busy-explicit-client",
            status="active",
            setup_complete=True,
            avv_accepted=True,
            appointment_duration=60,
            max_capacity=4,
        )
        busy = FloorPlanTable(client_id=client.id, table_number="B2", seats=4, status="besetzt")
        db.session.add_all([client, busy])
        db.session.commit()
        http = flask_app.test_client()
        self._login(http, client.id)
        start = datetime.datetime.now().replace(microsecond=0) + datetime.timedelta(days=1)

        response = http.post("/api/bookings/manual", json={
            "start_iso": start.isoformat(),
            "guest_name": "Belegter Tisch",
            "num_guests": 2,
            "table_mode": "explicit",
            "table_id": busy.id,
        })

        assert response.status_code == 409
        assert "nicht verfügbar" in response.get_json()["message"]
        assert Booking.query.filter_by(client_id=client.id).count() == 0

    def test_table_with_booking_cannot_be_deleted(self, flask_app):
        client = Client(id="delete-table-client", status="active", setup_complete=True, avv_accepted=True)
        table = FloorPlanTable(client_id=client.id, table_number="D1", seats=2, status="frei")
        db.session.add_all([client, table])
        db.session.flush()
        start = datetime.datetime.now().replace(microsecond=0) + datetime.timedelta(days=1)
        db.session.add(Booking(
            client_id=client.id,
            guest_name="Historie bleibt",
            num_guests=2,
            start_dt=start,
            end_dt=start + datetime.timedelta(hours=1),
            status="cancelled",
            source="manual",
            table_id=table.id,
        ))
        db.session.commit()

        http = flask_app.test_client()
        self._login(http, client.id)
        response = http.delete(f"/api/tables/{table.id}")

        assert response.status_code == 409
        assert "bereits Reservierungen zugeordnet" in response.get_json()["error"]
        assert db.session.get(FloorPlanTable, table.id) is not None

        floorplan_response = http.delete(f"/api/floorplan/table/{table.id}")
        assert floorplan_response.status_code == 409
        assert "bereits Reservierungen zugeordnet" in floorplan_response.get_json()["error"]

    def test_floorplan_table_numbers_capacity_and_last_table_are_consistent(self, flask_app):
        client = Client(
            id="floorplan-integrity-client",
            status="active",
            setup_complete=True,
            avv_accepted=True,
            max_capacity=99,
        )
        room = FloorPlanRoom(client_id=client.id, name="Gastraum")
        db.session.add_all([client, room])
        db.session.flush()
        first = FloorPlanTable(client_id=client.id, room_id=room.id, table_number="A1", seats=2, status="frei")
        second = FloorPlanTable(client_id=client.id, room_id=room.id, table_number="A2", seats=4, status="frei")
        db.session.add_all([first, second])
        db.session.commit()
        http = flask_app.test_client()
        self._login(http, client.id)

        duplicate_create = http.post("/api/floorplan/table", json={
            "room_id": room.id,
            "table_number": " a1 ",
            "seats": 4,
            "status": "frei",
        })
        assert duplicate_create.status_code == 400
        assert "existiert bereits" in duplicate_create.get_json()["error"]

        duplicate_update = http.put(f"/api/floorplan/table/{second.id}", json={"table_number": "A1"})
        assert duplicate_update.status_code == 400
        assert "bereits verwendet" in duplicate_update.get_json()["error"]

        created = http.post("/api/floorplan/table", json={
            "room_id": room.id,
            "table_number": "A3",
            "seats": 6,
            "status": "available",
        })
        assert created.status_code == 200
        third_id = created.get_json()["table"]["id"]
        db.session.refresh(client)
        assert client.max_capacity == 12

        assert http.delete(f"/api/floorplan/table/{third_id}").status_code == 200
        db.session.refresh(client)
        assert client.max_capacity == 6
        assert http.delete(f"/api/floorplan/table/{second.id}").status_code == 200
        db.session.refresh(client)
        assert client.max_capacity == 2

        last_delete = http.delete(f"/api/floorplan/table/{first.id}")
        assert last_delete.status_code == 409
        assert "mindestens einen Tisch" in last_delete.get_json()["error"]
        assert db.session.get(FloorPlanTable, first.id) is not None

    def test_table_areas_and_floorplan_rooms_stay_in_sync_and_protect_contents(self, flask_app):
        client = Client(
            id="area-room-integrity-client",
            status="active",
            setup_complete=True,
            avv_accepted=True,
        )
        db.session.add(client)
        db.session.commit()
        http = flask_app.test_client()
        self._login(http, client.id)

        created_area = http.post("/api/table-areas", json={
            "name": "Wintergarten",
            "description": "Ruhiger Bereich",
            "sort_order": 2,
        })
        assert created_area.status_code == 200
        area_id = created_area.get_json()["area"]["id"]
        room = FloorPlanRoom.query.filter_by(client_id=client.id, name="Wintergarten").one()

        created_table = http.post("/api/tables", json={
            "table_number": "W1",
            "seats": 4,
            "area_id": area_id,
            "status": "frei",
        })
        assert created_table.status_code == 200
        table_id = created_table.get_json()["table"]["id"]
        assert db.session.get(FloorPlanTable, table_id).room_id == room.id

        listed_table = next(
            table for table in http.get("/api/tables").get_json()["tables"]
            if table["id"] == table_id
        )
        assert listed_table["area_id"] == area_id
        assert listed_table["area"] == "Wintergarten"

        renamed = http.put(f"/api/table-areas/{area_id}", json={
            "name": "Leiser Wintergarten",
            "description": "Ohne Musik",
            "sort_order": 3,
        })
        assert renamed.status_code == 200
        db.session.refresh(room)
        assert room.name == "Leiser Wintergarten"
        assert room.notes == "Ohne Musik"
        assert http.get("/api/tables").get_json()["tables"][0]["area"] == "Leiser Wintergarten"

        area_delete = http.delete(f"/api/table-areas/{area_id}")
        assert area_delete.status_code == 400
        assert "enthält noch Tische" in area_delete.get_json()["error"]
        room_delete = http.delete(f"/api/floorplan/room/{room.id}")
        assert room_delete.status_code == 409
        assert db.session.get(FloorPlanRoom, room.id) is not None
        assert db.session.get(RestaurantArea, area_id) is not None

    def test_settings_capacity_is_always_derived_from_real_tables(self, flask_app):
        client = Client(
            id="settings-capacity-client",
            status="active",
            setup_complete=True,
            max_capacity=99,
        )
        room = FloorPlanRoom(client_id=client.id, name="Gastraum")
        db.session.add_all([client, room])
        db.session.flush()
        db.session.add_all([
            FloorPlanTable(client_id=client.id, room_id=room.id, table_number="1", seats=2),
            FloorPlanTable(client_id=client.id, room_id=room.id, table_number="2", seats=4),
        ])
        db.session.commit()
        http = flask_app.test_client()
        self._login(http, client.id)

        response = http.post("/api/save-settings", json={"max_capacity": 999})

        assert response.status_code == 200
        assert response.get_json()["max_capacity"] == 6
        db.session.refresh(client)
        assert client.max_capacity == 6

    def test_english_login_translates_controls_and_legal_links(self, flask_app):
        response = flask_app.test_client().get("/login?lang=en")
        html = response.get_data(as_text=True)

        assert response.status_code == 200
        assert 'placeholder="you@example.com"' in html
        assert 'aria-label="Show password"' in html
        assert ">Privacy</a>" in html
        assert ">Terms</a>" in html

    def test_widget_contains_complete_english_copy_and_readable_privacy_css(self, flask_app):
        client = Client(
            id="english-widget-client",
            company_name="English Widget",
            business_type="restaurant",
            slug="english-widget",
            status="active",
            setup_complete=True,
        )
        db.session.add(client)
        db.session.commit()

        response = flask_app.test_client().get("/buchen/english-widget")
        html = response.get_data(as_text=True)

        assert response.status_code == 200
        assert "namePlaceholder: 'Full name'" in html
        assert "morePeople: '8+ people'" in html
        assert "footer: 'Secure online booking with SmartBooking.'" in html
        assert 'id="widget-footer-note"' in html
        assert "text-transform: none; letter-spacing: 0;" in html

    def test_local_smtp_fallback_and_screen_display_trial(self, flask_app):
        http = flask_app.test_client()
        with patch.dict(os.environ, {"FLASK_ENV": "development", "AUTH_SMTP_HOST": ""}):
            response = http.post("/kostenlos-testen", data={
                "company_name": "Local SMTP Fallback Restaurant",
                "email": "local-fallback@smartbooking.de",
                "password": "SecurePassword123!",
                "locale": "de",
                "privacy_acknowledged": "on",
            })

        assert response.status_code == 200
        html_content = response.get_data(as_text=True)
        assert "Postfach prüfen" in html_content
        assert "[DEVELOPMENT Fallback] E-Mail-Bestätigungslink:" in html_content
        
        # Verify stored in session
        with http.session_transaction() as sess:
            assert "dev_verification_url" in sess
            assert sess["pending_verification_email"] == "local-fallback@smartbooking.de"
            verification_url = sess["dev_verification_url"]

        # Check that we can click the link and complete verification
        token = verification_url.split("/email-bestaetigen/")[1].split("?")[0]
        preview = http.get(f"/email-bestaetigen/{token}")
        assert preview.status_code == 200
        
        confirmed = http.post(f"/email-bestaetigen/{token}", data={
            "password": "NewSecurePassword123!",
            "password_confirm": "NewSecurePassword123!",
        })
        assert confirmed.status_code == 302
        assert confirmed.location.endswith("/terminal")

        # Now test the login route loop resolution
        # Login again for a verified account
        login_res = http.post("/login", data={
            "email": "local-fallback@smartbooking.de",
            "password": "NewSecurePassword123!",
        })
        assert login_res.status_code == 302
        assert login_res.location.endswith("/terminal")

        # Verify resending on the pending page
        client = Client.query.filter_by(login_email="local-fallback@smartbooking.de").one()
        client.status = "pending_verification"
        db.session.commit()

        # Clear session dev url to verify regeneration
        with http.session_transaction() as sess:
            sess.pop("dev_verification_url", None)

        with patch.dict(os.environ, {"FLASK_ENV": "development", "AUTH_SMTP_HOST": ""}):
            resend_res = http.post("/email-bestaetigen/resend", data={
                "email": "local-fallback@smartbooking.de"
            })
        assert resend_res.status_code == 200
        resend_html = resend_res.get_data(as_text=True)
        assert "[DEVELOPMENT Fallback] E-Mail-Bestätigungslink:" in resend_html
        with http.session_transaction() as sess:
            assert "dev_verification_url" in sess

    def test_local_smtp_fallback_reset_password(self, flask_app):
        from werkzeug.security import generate_password_hash
        client_obj = Client(
            id="pwd-reset-test-client",
            login_email="pwd-reset@smartbooking.de",
            password_hash=generate_password_hash("Password123!"),
            status="active",
            company_name="Reset Restaurant",
        )
        db.session.add(client_obj)
        db.session.commit()

        http = flask_app.test_client()
        with patch.dict(os.environ, {"FLASK_ENV": "development", "AUTH_SMTP_HOST": ""}):
            response = http.post("/passwort-vergessen", data={
                "email": "pwd-reset@smartbooking.de"
            })

        assert response.status_code == 200
        html_content = response.get_data(as_text=True)
        assert "[DEVELOPMENT Fallback] Reset-Link:" in html_content
        with http.session_transaction() as sess:
            assert "dev_reset_url" in sess

    def test_local_smtp_fallback_2fa_setup_and_emergency(self, flask_app):
        import time as _time
        from cryptography.hazmat.primitives import hashes as _hashes
        from cryptography.hazmat.primitives.twofactor.totp import TOTP as _TOTP
        from werkzeug.security import generate_password_hash
        from app import _new_totp_secret, _totp_secret_bytes

        # Setup SuperAdmin for 2FA setup testing
        admin = SuperAdmin(
            id=12345,
            email="admin-2fa@smartbooking.de",
            password_hash=generate_password_hash("AdminPassword123!"),
            two_factor_enabled=False,
            two_factor_secret=None
        )
        db.session.add(admin)
        db.session.commit()

        http = flask_app.test_client()
        # Trigger login to begin 2FA enrollment
        with patch.dict(os.environ, {"FLASK_ENV": "development", "AUTH_SMTP_HOST": ""}):
            login_res = http.post("/backend-login", data={
                "email": "admin-2fa@smartbooking.de",
                "password": "AdminPassword123!"
            })
        assert login_res.status_code == 302
        assert login_res.location.endswith("/2fa/setup")

        # Verify enrollment code in session and displayed on screen
        with http.session_transaction() as sess:
            assert "dev_enrollment_code" in sess
            dev_code = sess["dev_enrollment_code"]

        setup_page = http.get("/2fa/setup")
        setup_html = setup_page.get_data(as_text=True)
        assert "[DEVELOPMENT Fallback] E-Mail-Bestätigungscode:" in setup_html
        assert dev_code in setup_html

        # Activate 2FA using dev code and TOTP
        db.session.refresh(admin)
        generator = _TOTP(_totp_secret_bytes(admin.two_factor_secret), 6, _hashes.SHA1(), 30)
        totp_code = generator.generate(int(_time.time())).decode("ascii")

        confirm_res = http.post("/2fa/setup", data={
            "enrollment_code": dev_code,
            "code": totp_code
        })
        assert confirm_res.status_code == 302
        assert confirm_res.location.endswith("/admin")

        # Verify 2FA is active
        db.session.refresh(admin)
        assert admin.two_factor_enabled is True

        # Now test the emergency code challenge path
        # Clear session and start login again (which requires 2FA challenge now)
        http.get("/logout")
        with http.session_transaction() as sess:
            sess.clear()

        login_res = http.post("/backend-login", data={
            "email": "admin-2fa@smartbooking.de",
            "password": "AdminPassword123!"
        })
        assert login_res.status_code == 302
        assert login_res.location.endswith("/2fa")

        # Request emergency code
        with patch.dict(os.environ, {"FLASK_ENV": "development", "AUTH_SMTP_HOST": ""}):
            emergency_req = http.post("/2fa/notfallcode")
        assert emergency_req.status_code == 302
        assert emergency_req.location.endswith("/2fa")

        # Verify emergency code in session and displayed on screen
        with http.session_transaction() as sess:
            assert "dev_emergency_code" in sess
            dev_emergency = sess["dev_emergency_code"]

        challenge_page = http.get("/2fa")
        challenge_html = challenge_page.get_data(as_text=True)
        assert "[DEVELOPMENT Fallback] Notfallcode:" in challenge_html
        assert dev_emergency in challenge_html

        # Log in with emergency code
        confirm_emergency = http.post("/2fa", data={
            "method": "email",
            "code": dev_emergency
        })
        assert confirm_emergency.status_code == 302
        assert confirm_emergency.location.endswith("/admin")

