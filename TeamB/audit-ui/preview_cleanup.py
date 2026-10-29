import sqlite3

db_path = r"..\database\agentguard.db"
connection = sqlite3.connect(db_path)

query = """
DELETE FROM audit_records
WHERE timestamp < '2026-10-28'
   OR UPPER(COALESCE(risk, '')) = 'UNKNOWN'
   OR (
       UPPER(COALESCE(decision, '')) = 'NO_ACTION'
       AND LOWER(COALESCE(action, '')) = 'none'
   )
"""

try:
    cursor = connection.execute(query)
    print("Records deleted:", cursor.rowcount)
    connection.commit()

    remaining = connection.execute(
        "SELECT COUNT(*) FROM audit_records"
    ).fetchone()[0]

    print("Records remaining:", remaining)
except Exception:
    connection.rollback()
    raise
finally:
    connection.close()