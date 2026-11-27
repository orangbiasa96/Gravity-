import sqlite3
from contextlib import closing


with closing(sqlite3.connect("dnsdatabase.db")) as conn:
    # Return rows as dictionary-like objects instead of plain tuples
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    # 1. CREATE TABLE
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)

    # 2. INSERT (Create) - Always use '?' placeholders to prevent SQL injection
    cursor.execute(
        "INSERT INTO users (name, role) VALUES (?, ?)", 
        ("Alice", "Admin")
    )
    
    # Insert multiple rows at once
    more_users = [("Bob", "Editor"), ("Charlie", "Viewer")]
    cursor.executemany(
        "INSERT INTO users (name, role) VALUES (?, ?)", 
        more_users
    )
    conn.commit()  # Save changes

    # 3. SELECT (Read)
    cursor.execute("SELECT id, name, role FROM users WHERE role != ?", ("Viewer",))
    for row in cursor.fetchall():
        print(f"{row['id']}: {row['name']} ({row['role']})")

    # 4. UPDATE
    cursor.execute(
        "UPDATE users SET role = ? WHERE name = ?", 
        ("SuperAdmin", "Alice")
    )
    conn.commit()

    # 5. DELETE
    cursor.execute("DELETE FROM users WHERE name = ?", ("Charlie",))
    conn.commit()