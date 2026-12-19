import sqlite3
from datetime import datetime

DB_FILE = "scans.db"   # the notebook file that will be created in your folder


def get_connection():
    return sqlite3.connect(DB_FILE)


def init_db():
    """Creates the table (like a page with columns) if it does not exist yet."""
    conn = get_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT,
            kind TEXT,
            content TEXT,
            score INTEGER,
            verdict TEXT
        )
    """)
    conn.commit()
    conn.close()


def save_scan(kind, content, score, verdict):
    """Writes one new row into the table."""
    conn = get_connection()
    conn.execute(
        "INSERT INTO scans (created_at, kind, content, score, verdict) VALUES (?, ?, ?, ?, ?)",
        (datetime.now().strftime("%Y-%m-%d %H:%M"), kind, content[:200], score, verdict),
    )
    conn.commit()
    conn.close()


def get_history(limit=20):
    """Reads the newest rows back."""
    conn = get_connection()
    rows = conn.execute(
        "SELECT created_at, kind, content, score, verdict FROM scans ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return [
        {"time": r[0], "type": r[1], "content": r[2], "score": r[3], "verdict": r[4]}
        for r in rows
    ]


def clear_history():
    """Deletes all rows (good for privacy)."""
    conn = get_connection()
    conn.execute("DELETE FROM scans")
    conn.commit()
    conn.close()


def save_report(content, verdict):
    """Saves one user report in a second table called 'reports'."""
    conn = get_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT,
            content TEXT,
            verdict TEXT
        )
    """)
    conn.execute(
        "INSERT INTO reports (created_at, content, verdict) VALUES (?, ?, ?)",
        (datetime.now().strftime("%Y-%m-%d %H:%M"), content[:200], verdict),
    )
    conn.commit()
    conn.close()


def get_reports(limit=50):
    """Reads the newest reports."""
    conn = get_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT,
            content TEXT,
            verdict TEXT
        )
    """)
    rows = conn.execute(
        "SELECT created_at, content, verdict FROM reports ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return [{"time": r[0], "content": r[1], "verdict": r[2]} for r in rows]