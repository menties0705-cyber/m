#!/usr/bin/env python3
"""
export_sqlite_to_json.py
========================
Exportiert alle Tabellen der lokalen SQLite-Datenbank in JSON-Dateien.
Diese Dateien können anschließend mit import_json_to_postgres.py in PostgreSQL importiert werden.

Verwendung:
    python export_sqlite_to_json.py

Die exportierten Dateien werden im aktuellen Verzeichnis gespeichert:
    clients.json, bookings.json, staff_members.json, restaurant_tables.json,
    restaurant_areas.json, floorplan_rooms.json, floorplan_tables.json,
    floorplan_elements.json, audit_logs.json, super_admins.json

WICHTIG:
    - Passwörter werden NIEMALS im Klartext exportiert (nur Hashes/verschlüsselte Felder).
    - imap_password bleibt AES-256-verschlüsselt - der ENCRYPTION_KEY muss auf dem Zielsystem
      identisch sein, damit die Passwörter korrekt entschlüsselt werden können.
"""
import sqlite3
import json
import os
import sys
from datetime import datetime


def get_db_path():
    """Sucht die SQLite-Datenbankdatei."""
    candidates = [
        os.path.join("instance", "saas.db"),
        "saas.db",
        os.path.join(os.path.dirname(__file__), "instance", "saas.db"),
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    print("ERROR Keine SQLite-Datenbank gefunden.")
    print("   Geprüfte Pfade:", candidates)
    sys.exit(1)


def rows_to_dicts(cursor, table_name):
    """Alle Zeilen einer Tabelle als Liste von Dicts."""
    try:
        cursor.execute(f"SELECT * FROM {table_name}")
        columns = [desc[0] for desc in cursor.description]
        rows = cursor.fetchall()
        result = []
        for row in rows:
            d = {}
            for col, val in zip(columns, row):
                # Datetime-Objekte als ISO-String serialisieren
                if isinstance(val, datetime):
                    val = val.isoformat()
                d[col] = val
            result.append(d)
        return result
    except sqlite3.OperationalError as e:
        print(f"   WARN  Tabelle '{table_name}' nicht gefunden oder Fehler: {e}")
        return []


def export_table(cursor, table_name, filename, redact_fields=None):
    """Exportiert eine Tabelle in eine JSON-Datei."""
    redact_fields = redact_fields or []
    rows = rows_to_dicts(cursor, table_name)

    for row in rows:
        for field in redact_fields:
            if field in row and row[field]:
                # Passwort-Hashes und verschlüsselte Felder bleiben erhalten,
                # aber wir markieren sie zur Nachverfolgung.
                row[f"_export_note_{field}"] = "Encrypted/hashed - import as-is"

    with open(filename, "w", encoding="utf-8") as f:
        json.dump(rows, f, ensure_ascii=False, indent=2, default=str)

    print(f"   OK {table_name:<25} -> {filename:<40} ({len(rows)} Zeilen)")
    return len(rows)


def main():
    db_path = get_db_path()
    print(f"\nINFO SQLite-Datenbank gefunden: {db_path}")
    print(f"INFO Starte Export...\n")

    conn = sqlite3.connect(db_path)
    cur = conn.cursor()

    # Alle verfügbaren Tabellen anzeigen
    cur.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
    available_tables = [row[0] for row in cur.fetchall()]
    print(f"   Verfügbare Tabellen: {available_tables}\n")

    total_rows = 0
    export_time = datetime.now().isoformat()

    tables = [
        # (sqlite_table_name, output_filename, fields_to_note_but_keep)
        ("client",             "clients.json",           ["imap_password", "password_hash"]),
        ("booking",            "bookings.json",          ["guest_email"]),
        ("staff_member",       "staff_members.json",     ["password_hash"]),
        ("restaurant_table",   "restaurant_tables.json", []),
        ("restaurant_area",    "restaurant_areas.json",  []),
        ("floor_plan_room",    "floorplan_rooms.json",   []),
        ("floor_plan_table",   "floorplan_tables.json",  []),
        ("floor_plan_element", "floorplan_elements.json",[]),
        ("audit_log",          "audit_logs.json",        []),
        ("super_admin",        "super_admins.json",      ["password_hash"]),
    ]

    exported = []
    for table_name, filename, redact_fields in tables:
        if table_name in available_tables:
            count = export_table(cur, table_name, filename, redact_fields)
            total_rows += count
            exported.append({"table": table_name, "file": filename, "rows": count})
        else:
            print(f"   SKIP  Tabelle '{table_name}' nicht vorhanden - übersprungen.")

    # Metadaten-Datei für den Import
    meta = {
        "export_time": export_time,
        "source_db": os.path.abspath(db_path),
        "total_rows": total_rows,
        "tables": exported,
        "import_command": "python import_json_to_postgres.py",
        "note": (
            "WICHTIG: Der ENCRYPTION_KEY auf dem Zielsystem muss identisch mit dem "
            "Quellsystem sein, damit verschlüsselte imap_password-Felder korrekt "
            "entschlüsselt werden können."
        )
    }
    with open("export_meta.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)

    conn.close()

    print(f"\nOK Export abgeschlossen!")
    print(f"   Gesamt: {total_rows} Zeilen aus {len(exported)} Tabellen")
    print(f"   Metadaten: export_meta.json")
    print(f"\nINFO Nächster Schritt:")
    print(f"   1. DATABASE_URL auf Ziel-PostgreSQL setzen")
    print(f"   2. python import_json_to_postgres.py")


if __name__ == "__main__":
    main()
