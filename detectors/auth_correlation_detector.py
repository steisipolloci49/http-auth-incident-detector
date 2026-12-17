from datetime import datetime, timedelta
from app.db import get_connection


def detect_failed_then_success(
    dataset_split: str,
    min_failures: int = 4,
    failure_window_seconds: int = 120,
    success_after_seconds: int = 120,
) -> list[dict]:
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT id, timestamp, client_ip, username, event_type, reason, session_id
        FROM auth_logs
        WHERE dataset_split = ?
        ORDER BY timestamp ASC, id ASC
        """,
        (dataset_split,),
    ).fetchall()
    conn.close()

    # Grupimi sipas IP-së (ose mund të grupohet edhe sipas username)
    by_ip: dict[str, list[tuple[datetime, dict]]] = {}
    for r in rows:
        ts = datetime.fromisoformat(r["timestamp"])
        by_ip.setdefault(r["client_ip"], []).append((ts, dict(r)))

    alerts = []
    fail_win = timedelta(seconds=failure_window_seconds)
    succ_win = timedelta(seconds=success_after_seconds)

    for ip, events in by_ip.items():
        recent_failures: list[tuple[datetime, dict]] = []
        alerted = False

        for ts, ev in events:
            etype = ev["event_type"]
            if etype == "login_failed":
                recent_failures.append((ts, ev))
                recent_failures = [
                    (f_ts, f_ev) for (f_ts, f_ev) in recent_failures if ts - f_ts <= fail_win
                ]
            elif etype == "login_success" and not alerted:
                valid_fails = [
                    (f_ts, f_ev) for (f_ts, f_ev) in recent_failures if ts - f_ts <= succ_win
                ]
                if len(valid_fails) >= min_failures:
                    alerts.append({
                        "detector": "auth_fail_to_success",
                        "dataset_split": dataset_split,
                        "client_ip": ip,
                        "username": ev["username"],
                        "session_id": ev["session_id"],
                        "first_failure_time": valid_fails[0][0].isoformat(),
                        "success_time": ts.isoformat(),
                        "failed_attempts": len(valid_fails),
                        "threshold": min_failures,
                        "reason": f"{len(valid_fails)} failed logins followed by login_success for '{ev['username']}'",
                    })
                    alerted = True
                    recent_failures.clear()

    return alerts