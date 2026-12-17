from datetime import datetime, timezone
from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel

from app.db import get_connection, init_db

app = FastAPI(title="Local Auth & HTTP Logger Lab")

DEMO_USERS = {
    "steisi": "Steisi123!",
    "anja": "A12345.",
    "eno": "Ebabi123!",
    "gena": "Gmami12345!",
}


class LoginRequest(BaseModel):
    username: str
    password: str


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def log_http(
    request: Request,
    status_code: int,
    dataset_split: str = "live",
    custom_ip: str | None = None,
    custom_ts: str | None = None,
) -> None:
    client_ip = custom_ip or (request.client.host if request.client else "127.0.0.1")
    user_agent = request.headers.get("user-agent", "unknown")
    ts = custom_ts or now_iso()

    conn = get_connection()
    conn.execute(
        """
        INSERT INTO http_logs (timestamp, dataset_split, client_ip, method, path, status_code, user_agent)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (ts, dataset_split, client_ip, request.method, request.url.path, status_code, user_agent),
    )
    conn.commit()
    conn.close()


def log_auth(
    client_ip: str,
    username: str,
    event_type: str,
    reason: str,
    session_id: str,
    dataset_split: str = "live",
    custom_ts: str | None = None,
) -> None:
    ts = custom_ts or now_iso()
    conn = get_connection()
    conn.execute(
        """
        INSERT INTO auth_logs (timestamp, dataset_split, client_ip, username, event_type, reason, session_id)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (ts, dataset_split, client_ip, username, event_type, reason, session_id),
    )
    conn.commit()
    conn.close()


@app.on_event("startup")
def on_startup() -> None:
    init_db()


@app.get("/")
def home(
    request: Request,
    x_dataset_split: str = Header(default="live"),
    x_client_ip: str | None = Header(default=None),
    x_sim_ts: str | None = Header(default=None),
):
    log_http(request, 200, x_dataset_split, x_client_ip, x_sim_ts)
    return {"status": "ok", "page": "home"}


@app.get("/dashboard")
def dashboard(
    request: Request,
    x_dataset_split: str = Header(default="live"),
    x_client_ip: str | None = Header(default=None),
    x_sim_ts: str | None = Header(default=None),
):
    log_http(request, 200, x_dataset_split, x_client_ip, x_sim_ts)
    return {"status": "ok", "page": "dashboard"}


@app.post("/login")
def login(
    payload: LoginRequest,
    request: Request,
    x_session_id: str = Header(default="sess-default"),
    x_dataset_split: str = Header(default="live"),
    x_client_ip: str | None = Header(default=None),
    x_sim_ts: str | None = Header(default=None),
):
    client_ip = x_client_ip or (request.client.host if request.client else "127.0.0.1")
    user = payload.username.strip().lower()

    expected_pw = DEMO_USERS.get(user)
    if expected_pw is not None and payload.password == expected_pw:
        log_http(request, 200, x_dataset_split, client_ip, x_sim_ts)
        log_auth(
            client_ip=client_ip,
            username=user,
            event_type="login_success",
            reason="valid_credentials",
            session_id=x_session_id,
            dataset_split=x_dataset_split,
            custom_ts=x_sim_ts,
        )
        return {"status": "authenticated", "user": user}

    reason = "unknown_user" if expected_pw is None else "invalid_password"
    log_http(request, 401, x_dataset_split, client_ip, x_sim_ts)
    log_auth(
        client_ip=client_ip,
        username=user,
        event_type="login_failed",
        reason=reason,
        session_id=x_session_id,
        dataset_split=x_dataset_split,
        custom_ts=x_sim_ts,
    )
    raise HTTPException(status_code=401, detail="Invalid credentials")


@app.get("/logs/summary")
def logs_summary():
    conn = get_connection()
    http_count = conn.execute("SELECT COUNT(*) AS c FROM http_logs").fetchone()["c"]
    auth_count = conn.execute("SELECT COUNT(*) AS c FROM auth_logs").fetchone()["c"]
    conn.close()
    return {"http_logs": http_count, "auth_logs": auth_count}