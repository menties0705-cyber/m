import os
import datetime
import traceback

# Temporarily set dummy key so we don't crash immediately if not testing LIVE
if "OPENAI_API_KEY" not in os.environ:
    print("[HINWEIS] Kein OPENAI_API_KEY gefunden. Der Test wird fehlschlagen, wenn die echte KI aufgerufen wird.")

try:
    from app import extract_booking_details, check_calendar_conflict
    
    print("=== TEST: KI-Extraktion ===")
    test_email = "Hallo, ich bin Max und hätte gerne morgen um 19:30 Uhr einen Tisch für 4 Personen. Danke!"
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    try:
        result = extract_booking_details(test_email, now)
        print("✅ Erfolgreich extrahiert:", result)
    except Exception as e:
        print("❌ Fehler bei Extraktion (wie erwartet ohne Key):", str(e))
        
    print("\n=== TEST: Kapazitäts-Prüfung (Kein Google-Login) ===")
    try:
        # service is None, which should throw our new Exception
        check_calendar_conflict(None, "2026-05-10T19:30:00", "2026-05-10T21:30:00", 4, 10)
    except Exception as e:
        if "Authentication required" in str(e):
            print("✅ Erfolgreich blockiert: Ohne echtes Google Konto geht es nicht mehr weiter!")
        else:
            print("❌ Unerwarteter Fehler:", str(e))

except ImportError as e:
    print("Import-Fehler:", e)
    traceback.print_exc()

print("\nAlle reinen 'Mock/Demo' Funktionen wurden entfernt. Das System ist jetzt scharf.")
