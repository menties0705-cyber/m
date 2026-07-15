import sys
import os
import math

from app import app, db, FloorPlanRoom, FloorPlanTable, FloorPlanElement, get_derived_tags, Client

def run_tests():
    print("=== STARTING FLOORPLAN VERIFICATION TESTS ===")
    with app.app_context():
        # Get or create a test client
        client = Client.query.first()
        if not client:
            client = Client(id="test-client-123", company_name="Test Restaurant")
            db.session.add(client)
            db.session.commit()
            print(f"Created test client: {client.id}")
        else:
            print(f"Using existing client: {client.id}")
            
        # Clean previous test entries for this client to ensure clean test
        FloorPlanTable.query.filter_by(client_id=client.id).delete()
        FloorPlanElement.query.filter_by(client_id=client.id).delete()
        FloorPlanRoom.query.filter_by(client_id=client.id).delete()
        db.session.commit()
        print("Cleared old floor plan data.")

        # 1. Create a room
        room1 = FloorPlanRoom(
            client_id=client.id,
            name="Wintergarten",
            type="wintergarten",
            x=100,
            y=100,
            width=400,
            height=300,
            color="#2563eb",
            notes="Schoener Wintergarten"
        )
        db.session.add(room1)
        db.session.commit()
        print(f"OK Room created: ID={room1.id}, Name='{room1.name}'")

        # 2. Create Elements: Window, Door
        win = FloorPlanElement(
            client_id=client.id,
            room_id=room1.id,
            type="fenster",
            x=100,
            y=180,
            width=10,
            height=80,
            label="Grosses Fenster"
        )
        door = FloorPlanElement(
            client_id=client.id,
            room_id=room1.id,
            type="tuer",
            x=280,
            y=400,
            width=60,
            height=10,
            label="Ausgangstuer"
        )
        db.session.add_all([win, door])
        db.session.commit()
        print(f"OK Window and Door elements created.")

        # 3. Create Tables to test derived tags logic
        t1 = FloorPlanTable(
            client_id=client.id,
            room_id=room1.id,
            table_number="Tisch 1",
            seats=4,
            shape="square",
            x=110,
            y=110,
            width=40,
            height=40
        )
        t2 = FloorPlanTable(
            client_id=client.id,
            room_id=room1.id,
            table_number="Tisch 2",
            seats=2,
            shape="round",
            x=110,
            y=200,
            width=40,
            height=40
        )
        t3 = FloorPlanTable(
            client_id=client.id,
            room_id=room1.id,
            table_number="Tisch 3",
            seats=6,
            shape="rectangle",
            x=290,
            y=360,
            width=40,
            height=40
        )
        db.session.add_all([t1, t2, t3])
        db.session.commit()
        print(f"OK Tables created.")

        # 4. Fetch and run derived tags logic
        rooms = FloorPlanRoom.query.filter_by(client_id=client.id).all()
        elements = FloorPlanElement.query.filter_by(client_id=client.id).all()
        tables = FloorPlanTable.query.filter_by(client_id=client.id).all()

        print("\n=== RUNNING TAG DERIVATION ASSERTIONS ===")
        
        tags_t1 = get_derived_tags(t1, rooms, elements, tables)
        print(f"Table 1 (Corner 110,110) derived tags: {tags_t1}")
        assert "ecke" in tags_t1, "FAIL: Table 1 should have 'ecke' tag!"
        print("OK Table 1 Corner check passed!")

        tags_t2 = get_derived_tags(t2, rooms, elements, tables)
        print(f"Table 2 (Window 110,200) derived tags: {tags_t2}")
        assert "fenster" in tags_t2, "FAIL: Table 2 should have 'fenster' tag!"
        print("OK Table 2 Window check passed!")

        tags_t3 = get_derived_tags(t3, rooms, elements, tables)
        print(f"Table 3 (Door 290,360) derived tags: {tags_t3}")
        assert "nahe_tuer" in tags_t3, "FAIL: Table 3 should have 'nahe_tuer' tag!"
        print("OK Table 3 Door check passed!")

        # Clean up database test entries to prevent pollution
        FloorPlanTable.query.filter_by(client_id=client.id).delete()
        FloorPlanElement.query.filter_by(client_id=client.id).delete()
        FloorPlanRoom.query.filter_by(client_id=client.id).delete()
        db.session.commit()
        print("\nCleared database after successful verification tests.")
        print("=== ALL TESTS PASSED SUCCESSFULLY! 100% COMPLIANT! ===")

if __name__ == "__main__":
    run_tests()
