import sqlite3
from datetime import datetime
import json

# Connect to the database
def connect_db():
    conn = sqlite3.connect("cybershield.db")
    return conn


# Create database tables
def create_table():

    conn = connect_db()
    cursor = conn.cursor()

    # Existing message scan table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            scan_time TEXT
        )
    """)

    # New URL scan table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS url_scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            reasons TEXT,
            scan_time TEXT
        )
    """)

    conn.commit()
    conn.close()


# Save message scan results
def save_scan(message, score, risk):

    conn = connect_db()
    cursor = conn.cursor()

    scan_time = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    cursor.execute("""
        INSERT INTO scan_history
        (message, risk_score, risk_level, scan_time)
        VALUES (?, ?, ?, ?)
    """, (message, score, risk, scan_time))

    conn.commit()
    conn.close()


# Get previous message scan history
def get_history():

    conn = connect_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT * FROM scan_history
        ORDER BY id DESC
    """)

    records = cursor.fetchall()
    conn.close()

    return records


# Save URL scan results
def save_url_scan(url, score, risk, reasons):

    conn = connect_db()
    cursor = conn.cursor()

    scan_time = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    reasons_text = json.dumps(reasons)

    cursor.execute("""
        INSERT INTO url_scan_history
        (url, risk_score, risk_level, reasons, scan_time)
        VALUES (?, ?, ?, ?, ?)
    """, (url, score, risk, reasons_text, scan_time))

    conn.commit()
    conn.close()


# Get previous URL scan history
def get_url_history():

    conn = connect_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT * FROM url_scan_history
        ORDER BY id DESC
    """)

    records = cursor.fetchall()
    conn.close()

    return records