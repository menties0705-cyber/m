import os
import getpass
from app import app, db, SuperAdmin, validate_email_address
from werkzeug.security import generate_password_hash

def create_initial_admin(email, password):
    with app.app_context():
        # Sicherstellen, dass die Tabelle existiert
        db.create_all()
        
        # Prüfen, ob der Admin schon existiert
        existing = SuperAdmin.query.filter_by(email=email).first()
        if existing:
            print(f"[-] Admin mit der E-Mail {email} existiert bereits!")
            return
            
        # Passwort hashen und speichern
        hashed_pw = generate_password_hash(password)
        new_admin = SuperAdmin(email=email, password_hash=hashed_pw)
        db.session.add(new_admin)
        db.session.commit()
        print(f"[+] Super-Admin '{email}' wurde erfolgreich angelegt!")

if __name__ == "__main__":
    print("--- Super-Admin Erstellung ---")
    ADMIN_EMAIL = input("Super-Admin E-Mail [admin@smartbooking.de]: ").strip()
    if not ADMIN_EMAIL:
        ADMIN_EMAIL = "admin@smartbooking.de"
    
    # E-Mail-Validierung mit zentraler Funktion
    _admin_email_valid, _admin_email_msg, _ = validate_email_address(ADMIN_EMAIL, check_dns=True)
    if not _admin_email_valid:
        print(f"[-] Ungültige E-Mail-Adresse: {_admin_email_msg}")
        exit(1)
        
    ADMIN_PASSWORD = getpass.getpass("Super-Admin Passwort: ")
    if not ADMIN_PASSWORD:
        print("[-] Passwort darf nicht leer sein!")
        exit(1)
        
    print(f"Erstelle Super-Admin: {ADMIN_EMAIL}")
    create_initial_admin(ADMIN_EMAIL, ADMIN_PASSWORD)

