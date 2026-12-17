import sqlite3
from pathlib import Path

DB_PATH = Path("data/logs.db")


def get_connection(db_path: Path = DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path = DB_PATH) -> None:
    conn = get_connection(db_path)
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS http_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        dataset_split TEXT NOT NULL DEFAULT 'live',
        client_ip TEXT NOT NULL,
        method TEXT NOT NULL,
        path TEXT NOT NULL,
        status_code INTEGER NOT NULL,
        user_agent TEXT NOT NULL
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS auth_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        dataset_split TEXT NOT NULL DEFAULT 'live',
        client_ip TEXT NOT NULL,
        username TEXT NOT NULL,
        event_type TEXT NOT NULL,
        reason TEXT,
        session_id TEXT NOT NULL
    )
    """)

    cur.execute("CREATE INDEX IF NOT EXISTS idx_http_ts_ip ON http_logs(timestamp, client_ip)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_auth_ts_user_ip ON auth_logs(timestamp, username, client_ip)")

    conn.commit()
    conn.close()
    