
import sqlite3
from collections import Counter
from pathlib import Path


# Database is stored in this project's folder
DB_PATH = Path(__file__).resolve().parent / "security_logs.db"


def connect_db():
    """Create a connection to the SQLite database."""

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    return conn


def create_events_table(conn):
    """Create the events table if it does not exist."""

    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            username TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            source_file TEXT NOT NULL,
            line_number INTEGER NOT NULL,
            raw_line TEXT NOT NULL,
            occurrence INTEGER NOT NULL DEFAULT 1,
            UNIQUE(source_file, raw_line, occurrence)
        )
    """)


def upgrade_events_table(conn):
    """Move events from the old table layout to the new one."""

    columns = [row["name"] for row in conn.execute("PRAGMA table_info(events)")]

    if not columns or "occurrence" in columns:
        return

    old_rows = conn.execute("SELECT * FROM events ORDER BY id").fetchall()

    conn.execute("ALTER TABLE events RENAME TO events_old")
    create_events_table(conn)

    seen = Counter()

    for row in old_rows:
        key = (row["source_file"], row["raw_line"])
        seen[key] += 1
        conn.execute(
            "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (*tuple(row), seen[key])
        )

    conn.execute("DROP TABLE events_old")


def create_tables():
    """Create event and alert tables if they do not exist."""

    conn = connect_db()

    try:

        upgrade_events_table(conn)
        create_events_table(conn)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                username TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                event_count INTEGER NOT NULL,
                description TEXT NOT NULL
            )
        """)

        conn.commit()

    finally:
        conn.close()


def import_events(records):
    """Insert valid events without importing the same file lines twice."""

    conn = connect_db()
    inserted = 0

    try:

        cursor = conn.cursor()
        seen = Counter()

        for record in records:

            # Count identical lines, so real repeats are all kept
            key = (record["source_file"], record["raw_line"])
            seen[key] += 1

            cursor.execute("""
                INSERT OR IGNORE INTO events (
                    timestamp,
                    event_type,
                    username,
                    source_ip,
                    source_file,
                    line_number,
                    raw_line,
                    occurrence
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                record["timestamp"],
                record["event_type"],
                record["username"],
                record["source_ip"],
                record["source_file"],
                record["line_number"],
                record["raw_line"],
                seen[key]
            ))

            if cursor.rowcount > 0:
                inserted += 1

        conn.commit()

        return inserted

    finally:
        conn.close()


def get_all_events():
    """Return all imported events."""

    conn = connect_db()

    try:

        cursor = conn.execute("""
            SELECT * FROM events
            ORDER BY timestamp, id
        """)

        return cursor.fetchall()

    finally:
        conn.close()


def replace_alerts(alert_records):
    """Replace previous analysis results with new results."""

    conn = connect_db()

    try:

        conn.execute("DELETE FROM alerts")

        for alert in alert_records:

            conn.execute("""
                INSERT INTO alerts (
                    rule_name,
                    severity,
                    source_ip,
                    username,
                    first_seen,
                    last_seen,
                    event_count,
                    description
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert["rule_name"],
                alert["severity"],
                alert["source_ip"],
                alert["username"],
                alert["first_seen"],
                alert["last_seen"],
                alert["event_count"],
                alert["description"]
            ))

        conn.commit()

    finally:
        conn.close()


def get_all_alerts():
    """Return all generated alerts."""

    conn = connect_db()

    try:

        cursor = conn.execute("""
            SELECT * FROM alerts
            ORDER BY
                CASE severity
                    WHEN 'HIGH' THEN 1
                    WHEN 'MEDIUM' THEN 2
                    ELSE 3
                END,
                id
        """)

        return cursor.fetchall()

    finally:
        conn.close()


def get_event_statistics():
    """Return basic event statistics."""

    conn = connect_db()

    try:

        cursor = conn.execute("""
            SELECT
                COUNT(*) AS total_events,
                SUM(
                    CASE WHEN event_type = 'FAILED_LOGIN'
                    THEN 1 ELSE 0 END
                ) AS failed_logins,
                SUM(
                    CASE WHEN event_type = 'SUCCESS_LOGIN'
                    THEN 1 ELSE 0 END
                ) AS successful_logins
            FROM events
        """)

        return cursor.fetchone()

    finally:
        conn.close()


if __name__ == "__main__":
    create_tables()
    print("Security database and tables created successfully!")
