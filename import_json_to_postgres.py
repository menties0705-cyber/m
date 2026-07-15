#!/usr/bin/env python3
"""
import_json_to_postgres.py
==========================
Importiert die von export_sqlite_to_json.py exportierten JSON-Dateien
in eine PostgreSQL-Datenbank.

Voraussetzungen:
    pip install psycopg2-binary sqlalchemy flask flask-sqlalchemy python-dotenv cryptography

Verwendung:
    # DATABASE_URL setzen (z.B. in .env.production oder als Umgebungsvariable)
    export DATABASE_URL="postgresql://user:password@host:5432/dbname"
    export ENCRYPTION_KEY="dein-encryption-key"
    export FLASK_ENV="development"   # Wichtig: NOT production, damit keine Stripe-Checks laufen
    
    python import_json_to_postgres.py

WICHTIG:
    - Der ENCRYPTION_KEY muss identisch mit dem Quellsystem sein.
    - Alle bestehenden Daten werden NICHT gelöscht (idempotenter Upsert via ID).
    - Führe dieses Skript aus BEVOR du die App in Production startest.
"""
import os
import sys
import json
from datetime import datetime

# --- Dotenv laden ---
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
if not DATABASE_URL:
    print("ERROR DATABASE_URL ist nicht gesetzt.")
    print("   Setze DATABASE_URL=postgresql://user:pass@host:5432/db")
    sys.exit(1)

# Render/Railway fix
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

print(f"INFO Verbinde mit PostgreSQL...")
print(f"   URL: {DATABASE_URL[:DATABASE_URL.find('@') + 1]}***\n")


def parse_dt(val):
    """Konvertiert ISO-String in datetime-Objekt oder gibt None zurück."""
    if not val:
        return None
    try:
        return datetime.fromisoformat(str(val).replace("Z", "+00:00"))
    except Exception:
        return None


def load_json(filename):
    """Lädt eine JSON-Datei. Gibt leere Liste zurück wenn nicht vorhanden."""
    if not os.path.exists(filename):
        print(f"   WARN  {filename} nicht gefunden - übersprungen.")
        return []
    with open(filename, "r", encoding="utf-8") as f:
        return json.load(f)


def main():
    # Flask App Context für db.create_all() und Modelle
    # Das Skript importiert app.py direkt, um Modelle zu nutzen
    print("INFO Lade Flask-App-Kontext...")
    os.environ.setdefault("FLASK_ENV", "development")
    os.environ["DATABASE_URL"] = DATABASE_URL

    try:
        from app import app, db, Client, Booking, StaffMember, RestaurantTable, \
            RestaurantArea, FloorPlanRoom, FloorPlanTable, FloorPlanElement, \
            AuditLog, SuperAdmin
    except Exception as e:
        print(f"ERROR Konnte app.py nicht laden: {e}")
        print("   Stelle sicher dass du das Skript im Projektverzeichnis ausführst.")
        sys.exit(1)

    with app.app_context():
        print("INFO  Erstelle Datenbank-Schema (db.create_all)...")
        db.create_all()
        print("   OK Schema bereit.\n")

        # === CLIENTS ===
        print("INFO Importiere Clients...")
        clients_data = load_json("clients.json")
        imported, skipped = 0, 0
        for row in clients_data:
            existing = Client.query.get(row.get("id"))
            if existing:
                skipped += 1
                continue
            try:
                c = Client(
                    id=row["id"],
                    google_credentials=row.get("google_credentials"),
                    company_name=row.get("company_name", ""),
                    business_type=row.get("business_type", "other"),
                    max_capacity=row.get("max_capacity", 10),
                    appointment_duration=row.get("appointment_duration", 60),
                    buffer_minutes=row.get("buffer_minutes", 15),
                    human_in_the_loop=bool(row.get("human_in_the_loop", False)),
                    setup_complete=bool(row.get("setup_complete", False)),
                    email_tone=row.get("email_tone", "formell"),
                    email_footer_note=row.get("email_footer_note", ""),
                    # imap_password ist AES-256-verschlüsselt gespeichert.
                    # EncryptedType würde es nochmal verschlüsseln -> wir setzen es direkt via column.
                    imap_email=row.get("imap_email", ""),
                    inbound_email=row.get("inbound_email", ""),
                    password_hash=row.get("password_hash"),
                    plan=row.get("plan", "plus"),
                    emails_used=row.get("emails_used", 0),
                    status=row.get("status", "active"),
                    stripe_customer_id=row.get("stripe_customer_id"),
                    stripe_subscription_id=row.get("stripe_subscription_id"),
                    slug=row.get("slug"),
                    opening_hours=row.get("opening_hours"),
                    quota_reset_date=row.get("quota_reset_date", ""),
                )
                db.session.add(c)
                # imap_password direkt via setattr um EncryptedType-Doppelverschlüsselung zu vermeiden
                # (Wert ist bereits verschlüsselt aus SQLite)
                if row.get("imap_password"):
                    from sqlalchemy import text
                    # Direkt via SQL setzen um EncryptedType zu umgehen
                    db.session.flush()
                    db.session.execute(
                        text("UPDATE client SET imap_password = :pw WHERE id = :id"),
                        {"pw": row["imap_password"], "id": row["id"]}
                    )
                imported += 1
            except Exception as e:
                db.session.rollback()
                print(f"   WARN  Client {row.get('id')} Fehler: {e}")
        db.session.commit()
        print(f"   OK Clients: {imported} importiert, {skipped} übersprungen (bereits vorhanden)\n")

        # === BOOKINGS ===
        print("INFO Importiere Bookings...")
        bookings_data = load_json("bookings.json")
        imported, skipped = 0, 0
        for row in bookings_data:
            existing = Booking.query.get(row.get("id"))
            if existing:
                skipped += 1
                continue
            try:
                b = Booking(
                    id=row["id"],
                    client_id=row.get("client_id"),
                    guest_name=row.get("guest_name", "Gast"),
                    num_guests=row.get("num_guests", 1),
                    start_dt=parse_dt(row.get("start_dt")),
                    end_dt=parse_dt(row.get("end_dt")),
                    status=row.get("status", "confirmed"),
                    source=row.get("source", "manual"),
                    notes=row.get("notes", ""),
                    reminder_sent=bool(row.get("reminder_sent", False)),
                    table_id=row.get("table_id"),
                    created_at=parse_dt(row.get("created_at")),
                )
                db.session.add(b)
                # guest_email direkt via SQL (bereits AES-verschlüsselt)
                db.session.flush()
                if row.get("guest_email"):
                    from sqlalchemy import text
                    db.session.execute(
                        text("UPDATE booking SET guest_email = :ge WHERE id = :id"),
                        {"ge": row["guest_email"], "id": row["id"]}
                    )
                imported += 1
            except Exception as e:
                db.session.rollback()
                print(f"   WARN  Booking {row.get('id')} Fehler: {e}")
        db.session.commit()
        print(f"   OK Bookings: {imported} importiert, {skipped} übersprungen\n")

        # === STAFF MEMBERS ===
        print("INFO Importiere StaffMembers...")
        staff_data = load_json("staff_members.json")
        imported, skipped = 0, 0
        for row in staff_data:
            existing = StaffMember.query.get(row.get("id"))
            if existing:
                skipped += 1
                continue
            try:
                s = StaffMember(
                    id=row["id"],
                    client_id=row["client_id"],
                    name=row.get("name", "Mitarbeiter"),
                    email=row["email"],
                    password_hash=row["password_hash"],
                    role=row.get("role", "service"),
                    created_at=parse_dt(row.get("created_at")),
                )
                db.session.add(s)
                imported += 1
            except Exception as e:
                db.session.rollback()
                print(f"   WARN  StaffMember {row.get('id')} Fehler: {e}")
        db.session.commit()
        print(f"   OK StaffMembers: {imported} importiert, {skipped} übersprungen\n")

        # === RESTAURANT AREAS ===
        print("INFO Importiere RestaurantAreas...")
        areas_data = load_json("restaurant_areas.json")
        imported, skipped = 0, 0
        for row in areas_data:
            existing = RestaurantArea.query.get(row.get("id"))
            if existing:
                skipped += 1
                continue
            try:
                a = RestaurantArea(
                    id=row["id"],
                    client_id=row["client_id"],
                    name=row.get("name", "Bereich"),
                    description=row.get("description", ""),
                    sort_order=row.get("sort_order", 0),
                    created_at=parse_dt(row.get("created_at")),
                )
                db.session.add(a)
                imported += 1
            except Exception as e:
                db.session.rollback()
                print(f"   WARN  RestaurantArea {row.get('id')} Fehler: {e}")
        db.session.commit()
        print(f"   OK RestaurantAreas: {imported} importiert, {skipped} übersprungen\n")

        # === RESTAURANT TABLES ===
        print("INFO Importiere RestaurantTables...")
        tables_data = load_json("restaurant_tables.json")
        imported, skipped = 0, 0
        for row in tables_data:
            existing = RestaurantTable.query.get(row.get("id"))
            if existing:
                skipped += 1
                continue
            try:
                t = RestaurantTable(
                    id=row["id"],
                    client_id=row["client_id"],
                    table_number=row.get("table_number", "1"),
                    seats=row.get("seats", 2),
                    area=row.get("area", "Innenraum"),
                    area_id=row.get("area_id"),
                    status=row.get("status", "frei"),
                    tags=row.get("tags"),
                    x=row.get("x", 0),
                    y=row.get("y", 0),
                    width=row.get("width", 120),
                    height=row.get("height", 80),
                    created_at=parse_dt(row.get("created_at")),
                )
                db.session.add(t)
                imported += 1
            except Exception as e:
                db.session.rollback()
                print(f"   WARN  RestaurantTable {row.get('id')} Fehler: {e}")
        db.session.commit()
        print(f"   OK RestaurantTables: {imported} importiert, {skipped} übersprungen\n")

        # === FLOORPLAN ROOMS ===
        print("INFO Importiere FloorPlanRooms...")
        fp_rooms_data = load_json("floorplan_rooms.json")
        imported, skipped = 0, 0
        for row in fp_rooms_data:
            existing = FloorPlanRoom.query.get(row.get("id"))
            if existing:
                skipped += 1
                continue
            try:
                r = FloorPlanRoom(
                    id=row["id"],
                    client_id=row["client_id"],
                    name=row.get("name", "Raum"),
                    type=row.get("type", "innenraum"),
                    shape=row.get("shape", "rectangle"),
                    x=row.get("x", 50),
                    y=row.get("y", 50),
                    width=row.get("width", 300),
                    height=row.get("height", 200),
                    color=row.get("color", ""),
                    notes=row.get("notes", ""),
                    rotation=row.get("rotation", 0),
                    points=row.get("points", ""),
                    created_at=parse_dt(row.get("created_at")),
                )
                db.session.add(r)
                imported += 1
            except Exception as e:
                db.session.rollback()
                print(f"   WARN  FloorPlanRoom {row.get('id')} Fehler: {e}")
        db.session.commit()
        print(f"   OK FloorPlanRooms: {imported} importiert, {skipped} übersprungen\n")

        # === FLOORPLAN TABLES ===
        print("INFO Importiere FloorPlanTables...")
        fp_tables_data = load_json("floorplan_tables.json")
        imported, skipped = 0, 0
        for row in fp_tables_data:
            existing = FloorPlanTable.query.get(row.get("id"))
            if existing:
                skipped += 1
                continue
            try:
                t = FloorPlanTable(
                    id=row["id"],
                    client_id=row["client_id"],
                    room_id=row.get("room_id"),
                    table_number=row.get("table_number", "1"),
                    seats=row.get("seats", 2),
                    shape=row.get("shape", "square"),
                    x=row.get("x", 100),
                    y=row.get("y", 100),
                    width=row.get("width", 60),
                    height=row.get("height", 60),
                    status=row.get("status", "frei"),
                    tags=row.get("tags"),
                    notes=row.get("notes", ""),
                    rotation=row.get("rotation", 0),
                    created_at=parse_dt(row.get("created_at")),
                )
                db.session.add(t)
                imported += 1
            except Exception as e:
                db.session.rollback()
                print(f"   WARN  FloorPlanTable {row.get('id')} Fehler: {e}")
        db.session.commit()
        print(f"   OK FloorPlanTables: {imported} importiert, {skipped} übersprungen\n")

        # === FLOORPLAN ELEMENTS ===
        print("INFO Importiere FloorPlanElements...")
        fp_elements_data = load_json("floorplan_elements.json")
        imported, skipped = 0, 0
        for row in fp_elements_data:
            existing = FloorPlanElement.query.get(row.get("id"))
            if existing:
                skipped += 1
                continue
            try:
                e = FloorPlanElement(
                    id=row["id"],
                    client_id=row["client_id"],
                    room_id=row.get("room_id"),
                    type=row.get("type", "fenster"),
                    x=row.get("x", 100),
                    y=row.get("y", 100),
                    width=row.get("width", 40),
                    height=row.get("height", 20),
                    label=row.get("label", ""),
                    rotation=row.get("rotation", 0),
                    created_at=parse_dt(row.get("created_at")),
                )
                db.session.add(e)
                imported += 1
            except Exception as e:
                db.session.rollback()
                print(f"   WARN  FloorPlanElement {row.get('id')} Fehler: {e}")
        db.session.commit()
        print(f"   OK FloorPlanElements: {imported} importiert, {skipped} übersprungen\n")

        # === AUDIT LOGS ===
        print("INFO Importiere AuditLogs...")
        audit_data = load_json("audit_logs.json")
        imported, skipped = 0, 0
        for row in audit_data:
            existing = AuditLog.query.get(row.get("id"))
            if existing:
                skipped += 1
                continue
            try:
                log = AuditLog(
                    id=row["id"],
                    client_id=row.get("client_id"),
                    user_email=row.get("user_email"),
                    action=row.get("action", "IMPORT"),
                    details=row.get("details"),
                    ip_address=row.get("ip_address"),
                    created_at=parse_dt(row.get("created_at")),
                )
                db.session.add(log)
                imported += 1
            except Exception as e:
                db.session.rollback()
                print(f"   WARN  AuditLog {row.get('id')} Fehler: {e}")
        db.session.commit()
        print(f"   OK AuditLogs: {imported} importiert, {skipped} übersprungen\n")

        # === SUPER ADMINS ===
        print("INFO Importiere SuperAdmins...")
        admins_data = load_json("super_admins.json")
        imported, skipped = 0, 0
        for row in admins_data:
            existing = SuperAdmin.query.get(row.get("id"))
            if existing:
                skipped += 1
                continue
            try:
                adm = SuperAdmin(
                    id=row["id"],
                    email=row["email"],
                    password_hash=row["password_hash"],
                    created_at=parse_dt(row.get("created_at")),
                )
                db.session.add(adm)
                imported += 1
            except Exception as e:
                db.session.rollback()
                print(f"   WARN  SuperAdmin {row.get('id')} Fehler: {e}")
        db.session.commit()
        print(f"   OK SuperAdmins: {imported} importiert, {skipped} übersprungen\n")

    print("OK Import erfolgreich abgeschlossen!")
    print("\nINFO Nächste Schritte:")
    print("   1. Setze FLASK_ENV=production in deiner Cloud-Umgebung")
    print("   2. Starte die App mit: gunicorn app:app --bind 0.0.0.0:$PORT")
    print("   3. Prüfe die Daten im Admin-Dashboard")


if __name__ == "__main__":
    main()
