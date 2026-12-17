from datetime import datetime, timedelta
from app.db import get_connection


def detect_http_spikes(
    dataset_split: str,
    max_requests: int = 10,
    window_seconds: int = 60,
) -> list[dict]:
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT id, timestamp, client_ip, method, path, status_code
        FROM http_logs
        WHERE dataset_split = ?
        ORDER BY timestamp ASC, id ASC
        """,
        (dataset_split,),
    ).fetchall()
    conn.close()

    by_ip: dict[str, list[tuple[datetime, dict]]] = {}
    for r in rows:
        ts = datetime.fromisoformat(r["timestamp"])
        by_ip.setdefault(r["client_ip"], []).append((ts, dict(r)))

    alerts = []
    window = timedelta(seconds=window_seconds)

    for ip, items in by_ip.items():
        left = 0
        for right in range(len(items)):
            t_right = items[right][0]
            while items[left][0] < t_right - window:
                left += 1
            count = right - left + 1
            if count > max_requests:
                alerts.append({
                    "detector": "http_rate",
                    "dataset_split": dataset_split,
                    "client_ip": ip,
                    "alert_time": t_right.isoformat(),
                    "request_count": count,
                    "threshold": max_requests,
                    "window_seconds": window_seconds,
                    "reason": f"{count} HTTP requests in {window_seconds}s (>{max_requests})",
                })
                break  # 1 alarm kryesor për këtë IP në këtë dritare/skenar

    return alerts