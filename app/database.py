import sqlite3

DB_PATH = "/tmp/fleetsec.db"

def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db() -> None:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS drivers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            document_id TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT NOT NULL,
            vehicle_plate TEXT NOT NULL
        )
    """)
    cursor.execute("SELECT COUNT(*) FROM drivers")
    if cursor.fetchone()[0] == 0:
        cursor.executemany(
            "INSERT INTO drivers (full_name, document_id, email, phone, vehicle_plate) VALUES (?, ?, ?, ?, ?)",
            [
                ("Carlos Mendoza", "1015432198", "carlos.mendoza@fleetsec.co", "+573001112233", "ABC-123"),
                ("Laura Gómez", "1020789456", "laura.gomez@fleetsec.co", "+573104445566", "XYZ-789"),
                ("Andrés Silva", "80123456", "andres.silva@fleetsec.co", "+573207778899", "FLE-456"),
            ],
        )
    conn.commit()
    conn.close()
